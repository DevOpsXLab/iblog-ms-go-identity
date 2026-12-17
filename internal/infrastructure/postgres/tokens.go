package postgres

import (
	"context"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	notificationv1 "github.com/iBlog/iblog-ms-go-identity/gen/iblog/notification/v1"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/token"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/msg"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/outbox"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/pgxx"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/topics"
)

type Tokens struct{ Pool *pgxpool.Pool }

var _ token.Repository = (*Tokens)(nil)

func (r *Tokens) Issue(ctx context.Context, t token.Token, e token.Email) error {
	key := strconv.FormatInt(t.UserID, 10)
	return pgxx.WithTx(ctx, r.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO action_tokens (hash, user_id, purpose, expires_at) VALUES ($1,$2,$3,$4)`,
			t.Hash, t.UserID, string(t.Purpose), t.ExpiresAt); err != nil {
			return err
		}
		// The token hash doubles as dedupe id: one email per token.
		return outbox.Add(ctx, tx, outbox.Message{
			Topic: topics.NotificationEmailCmd, Key: key, Type: "notification.email.send", TraceParent: msg.TraceParent(ctx),
			Payload: &notificationv1.EmailCommand{
				Meta: msg.CommandMeta(ctx, producer, "notification.email.send", key),
				Command: &notificationv1.EmailCommand_Send{Send: &notificationv1.SendEmail{
					DedupeId: "identity:" + hex.EncodeToString(t.Hash),
					ToUserId: e.UserID, ToEmail: e.To, Template: e.Template, Vars: e.Vars,
				}},
			},
		})
	})
}

func (r *Tokens) Consume(ctx context.Context, hash []byte, p token.Purpose, now time.Time) (int64, bool, error) {
	var uid int64
	err := r.Pool.QueryRow(ctx, `UPDATE action_tokens SET used_at=$3
		WHERE hash=$1 AND purpose=$2 AND used_at IS NULL AND expires_at > $3 RETURNING user_id`, hash, string(p), now).Scan(&uid)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	return uid, err == nil, err
}

func (r *Tokens) Recent(ctx context.Context, userID int64, p token.Purpose, since time.Time) (int, error) {
	var n int
	err := r.Pool.QueryRow(ctx, `SELECT count(*) FROM action_tokens WHERE user_id=$1 AND purpose=$2 AND created_at > $3`,
		userID, string(p), since).Scan(&n)
	return n, err
}

func (r *Tokens) Store(ctx context.Context, t token.Token) error {
	_, err := r.Pool.Exec(ctx, `INSERT INTO action_tokens (hash, user_id, purpose, expires_at) VALUES ($1,$2,$3,$4)`,
		t.Hash, t.UserID, string(t.Purpose), t.ExpiresAt)
	return err
}

func (r *Tokens) Lookup(ctx context.Context, hash []byte, p token.Purpose, now time.Time) (int64, bool, error) {
	var uid int64
	err := r.Pool.QueryRow(ctx, `SELECT user_id FROM action_tokens
		WHERE hash=$1 AND purpose=$2 AND used_at IS NULL AND expires_at > $3`, hash, string(p), now).Scan(&uid)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	return uid, err == nil, err
}
