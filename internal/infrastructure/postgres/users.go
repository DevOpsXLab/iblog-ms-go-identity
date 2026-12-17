// Package postgres implements identity's repositories on its own database.
package postgres

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/errs"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/user"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/outbox"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/pgxx"
)

type Users struct{ Pool *pgxpool.Pool }

var _ user.Repository = (*Users)(nil)

const userCols = `id, username, email, email_verified_at, password_hash, display_name, bio,
	avatar_url, roles, pinned_post_id, deleted_at, created_at, version`

func scanUser(row pgx.Row) (*user.User, error) {
	var s user.Snapshot
	err := row.Scan(&s.ID, &s.Username, &s.Email, &s.EmailVerifiedAt, &s.PasswordHash, &s.DisplayName,
		&s.Bio, &s.AvatarURL, &s.Roles, &s.PinnedPostID, &s.DeletedAt, &s.CreatedAt, &s.Version)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, user.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return user.Rehydrate(s), nil
}

func (r *Users) NextID(ctx context.Context) (int64, error) {
	var id int64
	err := r.Pool.QueryRow(ctx, `SELECT nextval('users_id_seq')`).Scan(&id)
	return id, err
}

func (r *Users) Save(ctx context.Context, u *user.User) error {
	orig := u.OriginalVersion()
	events := u.PullEvents()
	if len(events) == 0 {
		return nil
	}
	msgs, err := toOutbox(ctx, u.ID(), orig+1, events)
	if err != nil {
		return err
	}
	err = pgxx.WithTx(ctx, r.Pool, func(tx pgx.Tx) error {
		if orig == 0 {
			_, err := tx.Exec(ctx, `INSERT INTO users (id, username, email, password_hash, display_name, created_at, version)
				VALUES ($1,$2,$3,$4,$5,$6,$7)`,
				u.ID(), u.Username(), u.Email(), u.PasswordHash(), u.DisplayName(), u.CreatedAt(), u.Version())
			if err != nil {
				return err
			}
		} else {
			tag, err := tx.Exec(ctx, `UPDATE users SET email_verified_at=$2, display_name=$3, bio=$4, avatar_url=$5,
				pinned_post_id=$6, deleted_at=$7, version=$8, password_hash=$10, updated_at=now()
				WHERE id=$1 AND version=$9`,
				u.ID(), u.EmailVerifiedAt(), u.DisplayName(), u.Bio(), u.AvatarURL(),
				u.PinnedPostID(), u.DeletedAt(), u.Version(), orig, u.PasswordHash())
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return errs.Conflict("user.concurrent_update", "user changed meanwhile, try again")
			}
		}
		return outbox.Add(ctx, tx, msgs...)
	})
	switch {
	case pgxx.IsUniqueViolation(err, "users_username_lower_key"):
		return errs.Conflict("user.username_taken", "username is taken")
	case pgxx.IsUniqueViolation(err, "users_email_lower_key"):
		return errs.Conflict("user.email_taken", "an account with this email exists")
	}
	return err
}

// Delete removes the user and its auth data. Purge calls it through the
// saga store, inside the saga transaction, via deleteUser.
func (r *Users) Delete(ctx context.Context, u *user.User) error {
	return pgxx.WithTx(ctx, r.Pool, func(tx pgx.Tx) error { return deleteUser(ctx, tx, u) })
}

func deleteUser(ctx context.Context, tx pgx.Tx, u *user.User) error {
	msgs, err := toOutbox(ctx, u.ID(), u.OriginalVersion()+1, u.PullEvents())
	if err != nil {
		return err
	}
	// sessions, user_mfa and user_backup_codes cascade.
	if _, err := tx.Exec(ctx, `DELETE FROM users WHERE id=$1`, u.ID()); err != nil {
		return err
	}
	return outbox.Add(ctx, tx, msgs...)
}

func (r *Users) ByID(ctx context.Context, id int64) (*user.User, error) {
	return scanUser(r.Pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE id=$1`, id))
}

func (r *Users) ByLogin(ctx context.Context, login string) (*user.User, error) {
	login = strings.ToLower(strings.TrimSpace(login))
	col := "lower(username)"
	if strings.Contains(login, "@") {
		col = "lower(email)"
	}
	return scanUser(r.Pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE `+col+`=$1`, login))
}

func (r *Users) ByIDs(ctx context.Context, ids []int64) ([]*user.User, error) {
	rows, err := r.Pool.Query(ctx, `SELECT `+userCols+` FROM users WHERE id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*user.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (r *Users) Search(ctx context.Context, prefix string, after int64, limit int) ([]*user.User, error) {
	rows, err := r.Pool.Query(ctx, `SELECT `+userCols+` FROM users
		WHERE ($1 = '' OR lower(username) LIKE $1 || '%' OR lower(email) LIKE $1 || '%') AND id > $2
		ORDER BY id LIMIT $3`, strings.ToLower(prefix), after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*user.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}
