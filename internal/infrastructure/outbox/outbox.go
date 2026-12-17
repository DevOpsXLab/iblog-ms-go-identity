// Package outbox writes Kafka messages in the same transaction as the domain
// change, and a relay publishes them. available_at lets a service schedule a
// command for later (delayed publish, 30-day purge) without a separate queue.
//
// Each service's migrations must include Schema.
package outbox

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"

	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/msg"
)

// Schema is copied into each service's first migration.
const Schema = `
CREATE TABLE IF NOT EXISTS outbox (
    id           UUID PRIMARY KEY,
    topic        TEXT        NOT NULL,
    key          TEXT        NOT NULL,
    payload      BYTEA       NOT NULL,
    event_type   TEXT        NOT NULL,
    trace_parent TEXT        NOT NULL DEFAULT '',
    available_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS outbox_available_idx ON outbox (available_at);
`

// Message is one row to publish.
type Message struct {
	Topic       string
	Key         string
	Type        string // event-type header
	Payload     proto.Message
	TraceParent string
	// AvailableAt delays publishing; zero means now.
	AvailableAt time.Time
}

// Add stores messages inside tx. Call it from the repository's save.
func Add(ctx context.Context, tx pgx.Tx, msgs ...Message) error {
	for _, m := range msgs {
		b, err := proto.Marshal(m.Payload)
		if err != nil {
			return fmt.Errorf("outbox marshal %s: %w", m.Type, err)
		}
		at := m.AvailableAt
		if at.IsZero() {
			at = time.Now()
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO outbox (id, topic, key, payload, event_type, trace_parent, available_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			msg.NewID(), m.Topic, m.Key, b, m.Type, m.TraceParent, at); err != nil {
			return fmt.Errorf("outbox insert: %w", err)
		}
	}
	return nil
}

// Producer is the part of *kgo.Client the relay needs.
type Producer interface {
	ProduceSync(ctx context.Context, rs ...*kgo.Record) kgo.ProduceResults
}

// Relay moves due rows to Kafka. Several replicas may run: SKIP LOCKED keeps
// them from sending the same row, and Kafka's idempotent producer plus the
// consumers' inbox absorb the rare duplicate after a crash.
type Relay struct {
	Pool     *pgxpool.Pool
	Producer Producer
	Batch    int
	Interval time.Duration
	Log      *slog.Logger
}

// Run polls until ctx ends.
func (r *Relay) Run(ctx context.Context) error {
	batch, every := r.Batch, r.Interval
	if batch <= 0 {
		batch = 200
	}
	if every <= 0 {
		every = 200 * time.Millisecond
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		n, err := r.flush(ctx, batch)
		if err != nil && !errors.Is(err, context.Canceled) {
			r.Log.ErrorContext(ctx, "outbox flush", "err", err)
		}
		if n == batch {
			continue // more waiting; don't sleep
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

func (r *Relay) flush(ctx context.Context, batch int) (int, error) {
	tx, err := r.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	rows, err := tx.Query(ctx,
		`SELECT id, topic, key, payload, event_type, trace_parent FROM outbox
		 WHERE available_at <= now()
		 ORDER BY available_at, created_at
		 LIMIT $1 FOR UPDATE SKIP LOCKED`, batch)
	if err != nil {
		return 0, err
	}
	var ids []string
	var recs []*kgo.Record
	for rows.Next() {
		var id, topic, key, typ, tp string
		var payload []byte
		if err := rows.Scan(&id, &topic, &key, &payload, &typ, &tp); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
		recs = append(recs, &kgo.Record{
			Topic: topic,
			Key:   []byte(key),
			Value: payload,
			Headers: []kgo.RecordHeader{
				{Key: "event-type", Value: []byte(typ)},
				{Key: "traceparent", Value: []byte(tp)},
				{Key: "content-type", Value: []byte("application/x-protobuf")},
			},
		})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(recs) == 0 {
		return 0, nil
	}
	if err := r.Producer.ProduceSync(ctx, recs...).FirstErr(); err != nil {
		return 0, fmt.Errorf("produce: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM outbox WHERE id = ANY($1::uuid[])`, ids); err != nil {
		return 0, err
	}
	return len(recs), tx.Commit(ctx)
}
