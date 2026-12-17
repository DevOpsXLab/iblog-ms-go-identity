package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/iBlog/iblog-ms-go-identity/internal/application"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/purge"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/user"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/outbox"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/pgxx"
)

type Purges struct{ Pool *pgxpool.Pool }

var _ application.PurgeStore = (*Purges)(nil)

const sagaCols = `user_id, participants, done, started_at, completed_at`

func scanSaga(row pgx.Row) (*purge.Saga, error) {
	var s purge.Saga
	err := row.Scan(&s.UserID, &s.Participants, &s.Done, &s.StartedAt, &s.CompletedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &s, err
}

func (r *Purges) Get(ctx context.Context, userID int64) (*purge.Saga, error) {
	return scanSaga(r.Pool.QueryRow(ctx, `SELECT `+sagaCols+` FROM purge_sagas WHERE user_id=$1`, userID))
}

func (r *Purges) Overdue(ctx context.Context, cutoff time.Time) ([]*purge.Saga, error) {
	rows, err := r.Pool.Query(ctx, `SELECT `+sagaCols+` FROM purge_sagas
		WHERE completed_at IS NULL AND started_at < $1 ORDER BY started_at LIMIT 100`, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*purge.Saga
	for rows.Next() {
		s, err := scanSaga(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (r *Purges) Begin(ctx context.Context, s *purge.Saga) error {
	return pgxx.WithTx(ctx, r.Pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO purge_sagas (user_id, participants, done, started_at)
			VALUES ($1,$2,$3,$4) ON CONFLICT (user_id) DO NOTHING`,
			s.UserID, s.Participants, s.Done, s.StartedAt)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return outbox.Add(ctx, tx, purgeRequested(ctx, s))
	})
}

func (r *Purges) Update(ctx context.Context, userID int64, fn func(*purge.Saga) (*user.User, error)) error {
	return pgxx.WithTx(ctx, r.Pool, func(tx pgx.Tx) error {
		s, err := scanSaga(tx.QueryRow(ctx, `SELECT `+sagaCols+` FROM purge_sagas WHERE user_id=$1 FOR UPDATE`, userID))
		if err != nil || s == nil {
			return err // an ack for an unknown saga is ignored
		}
		u, err := fn(s)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE purge_sagas SET done=$2, completed_at=$3 WHERE user_id=$1`,
			userID, s.Done, s.CompletedAt); err != nil {
			return err
		}
		if u != nil {
			return deleteUser(ctx, tx, u)
		}
		return nil
	})
}
