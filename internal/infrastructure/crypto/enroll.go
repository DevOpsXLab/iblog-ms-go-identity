package crypto

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/errs"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/pgxx"
)

// Issuer names the account in authenticator apps.
const Issuer = "iBlog"

// BackupCodeCount is how many backup codes a user holds at a time.
const BackupCodeCount = 10

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// HashBackupCode normalises like the monolith did (case, dashes, spaces).
func HashBackupCode(code string) string {
	c := strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
	h := sha256.Sum256([]byte(c))
	return hex.EncodeToString(h[:])
}

func newBackupCodes() []string {
	out := make([]string, BackupCodeCount)
	for i := range out {
		b := make([]byte, 5)
		_, _ = rand.Read(b)
		s := strings.ToLower(b32.EncodeToString(b)) // 8 chars
		out[i] = s[:4] + "-" + s[4:]
	}
	return out
}

func (m *MFA) Enabled(ctx context.Context, userID int64) (bool, error) {
	var on bool
	err := m.Pool.QueryRow(ctx, `SELECT enabled_at IS NOT NULL FROM user_mfa WHERE user_id=$1`, userID).Scan(&on)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return on, err
}

// Enroll stores a new pending secret (replacing an unconfirmed one) and
// returns it with its otpauth URI. It refuses while MFA is already on.
func (m *MFA) Enroll(ctx context.Context, userID int64, account string) (string, string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	secret := b32.EncodeToString(b)
	sealed, err := Seal(m.AEAD, secret)
	if err != nil {
		return "", "", err
	}
	tag, err := m.Pool.Exec(ctx, `INSERT INTO user_mfa (user_id, secret) VALUES ($1,$2)
		ON CONFLICT (user_id) DO UPDATE SET secret=EXCLUDED.secret, last_step=0, created_at=now()
		WHERE user_mfa.enabled_at IS NULL`, userID, sealed)
	if err != nil {
		return "", "", err
	}
	if tag.RowsAffected() == 0 {
		return "", "", errs.Conflict("mfa.already_enabled", "two-factor authentication is already on")
	}
	q := url.Values{"secret": {secret}, "issuer": {Issuer}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	uri := "otpauth://totp/" + url.PathEscape(Issuer+":"+account) + "?" + q.Encode()
	return secret, uri, nil
}

// Confirm turns MFA on when code matches the pending secret, and returns a
// fresh set of backup codes.
func (m *MFA) Confirm(ctx context.Context, userID int64, code string, now time.Time) ([]string, error) {
	var codes []string
	err := pgxx.WithTx(ctx, m.Pool, func(tx pgx.Tx) error {
		var sealed []byte
		err := tx.QueryRow(ctx, `SELECT secret FROM user_mfa WHERE user_id=$1 AND enabled_at IS NULL FOR UPDATE`, userID).Scan(&sealed)
		if errors.Is(err, pgx.ErrNoRows) {
			return errs.Conflict("mfa.not_started", "start two-factor setup first")
		}
		if err != nil {
			return err
		}
		secret, err := open(m.AEAD, sealed)
		if err != nil {
			return err
		}
		step, ok := verifyTOTP(secret, strings.ReplaceAll(strings.TrimSpace(code), " ", ""), now, 0)
		if !ok {
			return errs.Invalid("mfa.code_invalid", "authentication code is not valid")
		}
		if _, err := tx.Exec(ctx, `UPDATE user_mfa SET enabled_at=$2, last_step=$3 WHERE user_id=$1`, userID, now, step); err != nil {
			return err
		}
		codes, err = replaceCodes(ctx, tx, userID)
		return err
	})
	return codes, err
}

// RegenerateBackupCodes replaces all backup codes.
func (m *MFA) RegenerateBackupCodes(ctx context.Context, userID int64) ([]string, error) {
	var codes []string
	err := pgxx.WithTx(ctx, m.Pool, func(tx pgx.Tx) error {
		var err error
		codes, err = replaceCodes(ctx, tx, userID)
		return err
	})
	return codes, err
}

func replaceCodes(ctx context.Context, tx pgx.Tx, userID int64) ([]string, error) {
	if _, err := tx.Exec(ctx, `DELETE FROM user_backup_codes WHERE user_id=$1`, userID); err != nil {
		return nil, err
	}
	codes := newBackupCodes()
	for _, c := range codes {
		if _, err := tx.Exec(ctx, `INSERT INTO user_backup_codes (user_id, code_hash) VALUES ($1,$2)`, userID, HashBackupCode(c)); err != nil {
			return nil, err
		}
	}
	return codes, nil
}

// Disable turns MFA off and drops its secret and backup codes.
func (m *MFA) Disable(ctx context.Context, userID int64) error {
	return pgxx.WithTx(ctx, m.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM user_backup_codes WHERE user_id=$1`, userID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM user_mfa WHERE user_id=$1`, userID)
		return err
	})
}

func (m *MFA) Status(ctx context.Context, userID int64) (*time.Time, int, error) {
	var at *time.Time
	var left int
	err := m.Pool.QueryRow(ctx, `SELECT (SELECT enabled_at FROM user_mfa WHERE user_id=$1),
		(SELECT count(*) FROM user_backup_codes WHERE user_id=$1 AND used_at IS NULL)`, userID).Scan(&at, &left)
	return at, left, err
}
