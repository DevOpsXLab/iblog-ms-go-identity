// Package session holds refresh-token sessions. Access tokens are stateless
// JWTs; a session is what lets a client get a new one, and what logout revokes.
package session

import (
	"context"
	"time"
)

// TTL is how long a refresh token lives; each refresh rotates it.
const TTL = 30 * 24 * time.Hour

type Session struct {
	ID        string
	UserID    int64
	TokenHash []byte
	ExpiresAt time.Time
	RevokedAt *time.Time
	CreatedAt time.Time
}

func (s *Session) Active(now time.Time) bool {
	return s.RevokedAt == nil && now.Before(s.ExpiresAt)
}

type Repository interface {
	Create(ctx context.Context, s *Session) error
	ByTokenHash(ctx context.Context, hash []byte) (*Session, error) // nil, nil when absent
	// Rotate revokes old and creates next atomically, failing if old was
	// already revoked (a replayed refresh token).
	Rotate(ctx context.Context, oldID string, next *Session) (bool, error)
	Revoke(ctx context.Context, id string) error
	RevokeAll(ctx context.Context, userID int64) error
	// Active lists a user's live sessions, newest first.
	Active(ctx context.Context, userID int64, now time.Time) ([]*Session, error)
	// RevokeOwned revokes id only if it belongs to userID; false otherwise.
	RevokeOwned(ctx context.Context, id string, userID int64) (bool, error)
}
