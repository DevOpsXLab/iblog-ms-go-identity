// Package token holds single-use action tokens sent by email: confirm an
// address, reset a password. Only a hash is stored; the raw token lives in
// the email.
package token

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"time"
)

type Purpose string

const (
	VerifyEmail   Purpose = "verify_email"
	ResetPassword Purpose = "reset_password"
	// MFALogin is the ticket between a password check and its MFA code.
	MFALogin Purpose = "mfa_login"
)

// TTL is how long each kind of token works.
func (p Purpose) TTL() time.Duration {
	switch p {
	case ResetPassword:
		return time.Hour
	case MFALogin:
		return 5 * time.Minute
	}
	return 48 * time.Hour
}

// MaxPerHour caps how many tokens of a purpose one user can be sent, so the
// endpoints cannot be used to flood an inbox.
const MaxPerHour = 3

type Token struct {
	Hash      []byte
	UserID    int64
	Purpose   Purpose
	ExpiresAt time.Time
}

// New returns a fresh token and the raw value to send.
func New(userID int64, p Purpose, now time.Time) (Token, string) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	raw := base64.RawURLEncoding.EncodeToString(b)
	return Token{Hash: Hash(raw), UserID: userID, Purpose: p, ExpiresAt: now.Add(p.TTL())}, raw
}

func Hash(raw string) []byte {
	h := sha256.Sum256([]byte(raw))
	return h[:]
}

// Email is the message that carries a token (notification.email.cmd.v1).
type Email struct {
	UserID   int64
	To       string
	Template string
	Vars     map[string]string
}

type Repository interface {
	// Issue stores t and enqueues its email in one transaction.
	Issue(ctx context.Context, t Token, e Email) error
	// Store keeps a token that is handed back directly, not emailed.
	Store(ctx context.Context, t Token) error
	// Lookup returns the user of a live token without using it up.
	Lookup(ctx context.Context, hash []byte, p Purpose, now time.Time) (userID int64, ok bool, err error)
	// Consume marks a live token used and returns its user; ok=false when the
	// token is unknown, expired, used, or for another purpose.
	Consume(ctx context.Context, hash []byte, p Purpose, now time.Time) (userID int64, ok bool, err error)
	// Recent counts tokens of p issued to userID since t.
	Recent(ctx context.Context, userID int64, p Purpose, since time.Time) (int, error)
}
