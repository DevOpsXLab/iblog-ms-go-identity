package application

import (
	"context"
	"time"

	"github.com/iBlog/iblog-ms-go-identity/internal/domain/access"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/purge"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/user"
)

// PasswordHasher hashes and checks passwords (argon2id in infrastructure).
type PasswordHasher interface {
	Hash(password string) (string, error)
	Verify(hash, password string) (bool, error)
}

// TokenIssuer signs access tokens.
type TokenIssuer interface {
	Issue(userID int64, g access.Grant, now time.Time) (string, time.Time, error)
}

// MFA checks second factors. required=false means the user has no MFA.
type MFA interface {
	Check(ctx context.Context, userID int64, code string, now time.Time) (required, ok bool, err error)
	Enabled(ctx context.Context, userID int64) (bool, error)
	// Status reports whether MFA is on, since when, and unused backup codes.
	Status(ctx context.Context, userID int64) (enabledAt *time.Time, backupLeft int, err error)
	// Enroll stores a pending secret; it returns the secret and otpauth URI.
	Enroll(ctx context.Context, userID int64, account string) (secret, uri string, err error)
	// Confirm enables MFA when code matches and returns new backup codes.
	Confirm(ctx context.Context, userID int64, code string, now time.Time) ([]string, error)
	RegenerateBackupCodes(ctx context.Context, userID int64) ([]string, error)
	Disable(ctx context.Context, userID int64) error
}

// Revocations tells the gateway to reject access tokens issued before now
// (logout-all, bans). Backed by Redis.
type Revocations interface {
	RevokeBefore(ctx context.Context, userID int64, t time.Time) error
}

// UserCache drops cached views of a user after a change.
type UserCache interface {
	Invalidate(ctx context.Context, userID int64)
}

// Sanctions is the local view of moderation bans; Login and Refresh check it.
type Sanctions interface {
	Set(ctx context.Context, userID int64, active bool, until *time.Time, at time.Time) error
	Active(ctx context.Context, userID int64, now time.Time) (bool, error)
}

// PurgeStore runs saga steps atomically with the outbox.
type PurgeStore interface {
	purge.Repository
	// Begin saves a new saga and its PurgeRequested event. Starting a saga
	// that already exists is a no-op (the command may be redelivered).
	Begin(ctx context.Context, s *purge.Saga) error
	// Update locks the saga, applies fn and saves it. If fn completes the
	// saga, the same transaction deletes the user's rows and writes the
	// user's Purged event (pulled from u).
	Update(ctx context.Context, userID int64, fn func(*purge.Saga) (u *user.User, err error)) error
}

// Attempts counts failed sign-ins per key over a window (Redis). An error
// from Count fails open: a Redis outage must not lock everyone out.
// PolicyFeed hands the enabled access policies to the other services,
// which decide them on every call (they cannot ask identity each time).
type PolicyFeed interface {
	Publish(ctx context.Context, ps []access.Policy) error
}

type Attempts interface {
	Count(ctx context.Context, key string) (int, error)
	// Fail records one failure; the window starts at the first one.
	Fail(ctx context.Context, key string, window time.Duration) error
	Clear(ctx context.Context, key string) error
}
