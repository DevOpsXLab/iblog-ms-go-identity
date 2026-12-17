package crypto

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 TOTP uses HMAC-SHA1; authenticator apps expect it
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// MFA checks TOTP codes (±1 step, no replay) and single-use backup codes.
type MFA struct {
	Pool *pgxpool.Pool
	AEAD cipher.AEAD
}

// NewAEAD builds the cipher that seals TOTP secrets from a 32-byte key.
func NewAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("MFA_KEY must be 32 bytes")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// Seal encrypts a base32 TOTP secret (used by enrolment and the importer).
func Seal(a cipher.AEAD, secret string) ([]byte, error) {
	nonce := make([]byte, a.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return a.Seal(nonce, nonce, []byte(secret), nil), nil
}

func open(a cipher.AEAD, sealed []byte) (string, error) {
	n := a.NonceSize()
	if len(sealed) < n {
		return "", errors.New("mfa: sealed secret too short")
	}
	b, err := a.Open(nil, sealed[:n], sealed[n:], nil)
	return string(b), err
}

func (m *MFA) Check(ctx context.Context, userID int64, code string, now time.Time) (required, ok bool, err error) {
	var sealed []byte
	var lastStep int64
	err = m.Pool.QueryRow(ctx, `SELECT secret, last_step FROM user_mfa WHERE user_id=$1 AND enabled_at IS NOT NULL`, userID).
		Scan(&sealed, &lastStep)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return true, false, err
	}
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if code == "" {
		return true, false, nil
	}
	if len(code) == 6 {
		secret, err := open(m.AEAD, sealed)
		if err != nil {
			return true, false, fmt.Errorf("mfa: open secret: %w", err)
		}
		step, ok := verifyTOTP(secret, code, now, lastStep)
		if !ok {
			return true, false, nil
		}
		// Record the step so the same code cannot be replayed.
		tag, err := m.Pool.Exec(ctx, `UPDATE user_mfa SET last_step=$2 WHERE user_id=$1 AND last_step < $2`, userID, step)
		return true, err == nil && tag.RowsAffected() == 1, err
	}
	// Same normalisation as the monolith, so imported hashes keep working.
	tag, err := m.Pool.Exec(ctx, `UPDATE user_backup_codes SET used_at=now()
		WHERE user_id=$1 AND code_hash=$2 AND used_at IS NULL`, userID, HashBackupCode(code))
	return true, err == nil && tag.RowsAffected() == 1, err
}

// verifyTOTP accepts the current 30s step and one either side, never a step
// at or before lastStep. It returns the matching step.
func verifyTOTP(secret, code string, now time.Time, lastStep int64) (int64, bool) {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimRight(secret, "=")))
	if err != nil {
		return 0, false
	}
	cur := now.Unix() / 30
	for _, step := range []int64{cur - 1, cur, cur + 1} {
		if step <= lastStep {
			continue
		}
		if hmac.Equal([]byte(totpAt(key, step)), []byte(code)) {
			return step, true
		}
	}
	return 0, false
}

func totpAt(key []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	h := hmac.New(sha1.New, key)
	h.Write(msg[:])
	sum := h.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1_000_000)
}
