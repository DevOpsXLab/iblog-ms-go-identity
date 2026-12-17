package postgres

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Sanctions is identity's projection of moderation bans and suspensions.
type Sanctions struct{ Pool *pgxpool.Pool }

// Set records a sanction (active) or its lift. until=nil is permanent.
// Rows for unknown users are skipped.
func (r *Sanctions) Set(ctx context.Context, userID int64, active bool, until *time.Time, at time.Time) error {
	_, err := r.Pool.Exec(ctx, `INSERT INTO sanctions (user_id, active, until, at)
		SELECT $1, $2, $3, $4 WHERE EXISTS (SELECT 1 FROM users WHERE id=$1)
		ON CONFLICT (user_id) DO UPDATE SET active=EXCLUDED.active, until=EXCLUDED.until, at=EXCLUDED.at
		WHERE sanctions.at <= EXCLUDED.at`, userID, active, until, at)
	return err
}

// Active reports whether userID is banned or suspended at now.
func (r *Sanctions) Active(ctx context.Context, userID int64, now time.Time) (bool, error) {
	var ok bool
	err := r.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sanctions
		WHERE user_id=$1 AND active AND (until IS NULL OR until > $2))`, userID, now).Scan(&ok)
	return ok, err
}
