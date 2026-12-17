package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/iBlog/iblog-ms-go-identity/internal/domain/session"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/pgxx"
)

type Sessions struct{ Pool *pgxpool.Pool }

var _ session.Repository = (*Sessions)(nil)

func (r *Sessions) Create(ctx context.Context, s *session.Session) error {
	_, err := r.Pool.Exec(ctx, `INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES ($1,$2,$3,$4)`,
		s.ID, s.UserID, s.TokenHash, s.ExpiresAt)
	return err
}

func (r *Sessions) ByTokenHash(ctx context.Context, hash []byte) (*session.Session, error) {
	var s session.Session
	err := r.Pool.QueryRow(ctx, `SELECT id, user_id, token_hash, expires_at, revoked_at FROM sessions WHERE token_hash=$1`, hash).
		Scan(&s.ID, &s.UserID, &s.TokenHash, &s.ExpiresAt, &s.RevokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &s, err
}

func (r *Sessions) Rotate(ctx context.Context, oldID string, next *session.Session) (bool, error) {
	rotated := false
	err := pgxx.WithTx(ctx, r.Pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL`, oldID)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES ($1,$2,$3,$4)`,
			next.ID, next.UserID, next.TokenHash, next.ExpiresAt); err != nil {
			return err
		}
		rotated = true
		return nil
	})
	return rotated, err
}

func (r *Sessions) Revoke(ctx context.Context, id string) error {
	_, err := r.Pool.Exec(ctx, `UPDATE sessions SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL`, id)
	return err
}

func (r *Sessions) RevokeAll(ctx context.Context, userID int64) error {
	_, err := r.Pool.Exec(ctx, `UPDATE sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, userID)
	return err
}

func (r *Sessions) Active(ctx context.Context, userID int64, now time.Time) ([]*session.Session, error) {
	rows, err := r.Pool.Query(ctx, `SELECT id, user_id, expires_at, created_at FROM sessions
		WHERE user_id=$1 AND revoked_at IS NULL AND expires_at > $2 ORDER BY created_at DESC LIMIT 100`, userID, now)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (*session.Session, error) {
		var s session.Session
		return &s, row.Scan(&s.ID, &s.UserID, &s.ExpiresAt, &s.CreatedAt)
	})
}

func (r *Sessions) RevokeOwned(ctx context.Context, id string, userID int64) (bool, error) {
	t, err := r.Pool.Exec(ctx, `UPDATE sessions SET revoked_at=now() WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL`, id, userID)
	return err == nil && t.RowsAffected() == 1, err
}
