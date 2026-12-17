// Package kafkax wraps franz-go: an idempotent producer for the outbox relay,
// and a consumer that decodes proto, retries through delay topics and parks
// poison messages in a per-group DLQ.
package kafkax

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"go.opentelemetry.io/otel/propagation"
	"google.golang.org/protobuf/proto"

	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/topics"
)

// NewProducer returns a client tuned for the relay: acks=all, idempotent
// (franz-go's default), and keyed partitioning so order holds per aggregate.
func NewProducer(brokers []string, clientID string) (*kgo.Client, error) {
	return kgo.NewClient(
		kgo.SeedBrokers(brokers...),
		kgo.ClientID(clientID),
		kgo.RequiredAcks(kgo.AllISRAcks()),
		kgo.ProducerLinger(5*time.Millisecond),
		kgo.RecordPartitioner(kgo.StickyKeyPartitioner(nil)),
	)
}

// Handler processes one decoded message. Returning an error sends the record
// to the next retry stage; errors wrapped with Permanent go straight to DLQ.
type Handler func(ctx context.Context, rec *kgo.Record) error

type permanentError struct{ error }

func (p permanentError) Unwrap() error { return p.error }

// Permanent marks an error that retrying cannot fix (bad payload, unknown type).
func Permanent(err error) error { return permanentError{err} }

// Decode unmarshals rec.Value into m, marking failures permanent.
func Decode(rec *kgo.Record, m proto.Message) error {
	if err := proto.Unmarshal(rec.Value, m); err != nil {
		return Permanent(fmt.Errorf("decode %s: %w", rec.Topic, err))
	}
	return nil
}

// Context returns ctx carrying the traceparent header of rec.
func Context(ctx context.Context, rec *kgo.Record) context.Context {
	c := propagation.MapCarrier{}
	for _, h := range rec.Headers {
		if h.Key == "traceparent" {
			c.Set("traceparent", string(h.Value))
		}
	}
	return propagation.TraceContext{}.Extract(ctx, c)
}

// Consumer reads Topics (plus their retry topics) as Group.
type Consumer struct {
	Brokers []string
	Group   string
	Topics  []string
	Handler Handler
	Log     *slog.Logger
}

// Run consumes until ctx ends. Base topics and each retry stage get their own
// client, so a stage waiting out its delay never holds back fresh traffic or
// another stage. Offsets are committed only after the handler (or the
// hand-off to a retry/DLQ topic) succeeds, so delivery is at-least-once.
func (c *Consumer) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errc := make(chan error, 1+len(topics.RetryStages))
	go func() { errc <- c.consume(ctx, c.Group, c.Topics, -1) }()
	for i := range topics.RetryStages {
		subs := make([]string, 0, len(c.Topics))
		for _, t := range c.Topics {
			subs = append(subs, topics.Retry(t, i))
		}
		group := c.Group + ".retry." + topics.RetryStages[i].String()
		go func() { errc <- c.consume(ctx, group, subs, i) }()
	}
	err := <-errc
	cancel()
	for range topics.RetryStages {
		<-errc
	}
	return err
}

// consume runs one client. The base client blocks rebalances while a batch is
// in flight, so commits never race a revoke. Retry clients may sleep for a
// whole stage delay, longer than a rebalance may wait, so they let rebalances
// through and treat a failed commit as a harmless redelivery.
func (c *Consumer) consume(ctx context.Context, group string, subs []string, stage int) error {
	opts := []kgo.Opt{
		kgo.SeedBrokers(c.Brokers...),
		kgo.ConsumerGroup(group),
		kgo.ConsumeTopics(subs...),
		kgo.DisableAutoCommit(),
		kgo.RequiredAcks(kgo.AllISRAcks()),
	}
	if stage < 0 {
		opts = append(opts, kgo.BlockRebalanceOnPoll())
	}
	cl, err := kgo.NewClient(opts...)
	if err != nil {
		return err
	}
	defer cl.Close()

	for {
		fetches := cl.PollFetches(ctx)
		if ctx.Err() != nil {
			cl.AllowRebalance()
			return ctx.Err()
		}
		fetches.EachError(func(t string, p int32, err error) {
			c.Log.ErrorContext(ctx, "kafka fetch", "topic", t, "partition", p, "err", err)
		})
		var failed error
		fetches.EachRecord(func(rec *kgo.Record) {
			if failed != nil {
				return
			}
			failed = c.handle(ctx, cl, rec, stage)
		})
		if failed == nil {
			if err := cl.CommitUncommittedOffsets(ctx); err != nil {
				if stage < 0 {
					failed = err
				} else {
					c.Log.WarnContext(ctx, "retry commit", "group", group, "err", err)
				}
			}
		}
		cl.AllowRebalance()
		if failed != nil {
			// Could not hand off or commit: stop so the orchestrator restarts us
			// and the uncommitted records are redelivered.
			return failed
		}
	}
}

func (c *Consumer) handle(ctx context.Context, cl *kgo.Client, rec *kgo.Record, stage int) error {
	base := rec.Topic
	if stage >= 0 {
		base = strings.TrimSuffix(rec.Topic, ".retry."+topics.RetryStages[stage].String())
		// Wait out the stage delay. Only this stage's client sleeps.
		due := rec.Timestamp.Add(topics.RetryStages[stage])
		if d := time.Until(due); d > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(d):
			}
		}
	}
	err := c.Handler(Context(ctx, rec), rec)
	if err == nil {
		return nil
	}
	next := topics.DLQ(base, c.Group)
	var perm permanentError
	if !errors.As(err, &perm) && stage+1 < len(topics.RetryStages) {
		next = topics.Retry(base, stage+1)
	}
	c.Log.WarnContext(ctx, "handler failed", "topic", rec.Topic, "to", next, "err", err)
	out := &kgo.Record{
		Topic:   next,
		Key:     rec.Key,
		Value:   rec.Value,
		Headers: append(append([]kgo.RecordHeader{}, rec.Headers...), kgo.RecordHeader{Key: "error", Value: []byte(err.Error())}, kgo.RecordHeader{Key: "attempt", Value: []byte(strconv.Itoa(stage + 2))}),
	}
	return cl.ProduceSync(ctx, out).FirstErr()
}

// BaseTopic strips a retry suffix, so handlers can switch on the original topic.
func BaseTopic(topic string) string {
	b, _ := splitRetry(topic)
	return b
}

// splitRetry turns "x.v1.retry.30s" into ("x.v1", 0); a base topic gives -1.
func splitRetry(topic string) (string, int) {
	i := strings.LastIndex(topic, ".retry.")
	if i < 0 {
		return topic, -1
	}
	base := topic[:i]
	for s := range topics.RetryStages {
		if topics.Retry(base, s) == topic {
			return base, s
		}
	}
	return topic, -1
}
