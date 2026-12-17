// Package msg builds the proto metadata that heads every Kafka message.
package msg

import (
	"context"
	"strconv"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel/propagation"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/iBlog/iblog-ms-go-identity/gen/iblog/common/v1"
)

// NewID returns a UUIDv7 string: time-ordered, so inbox indexes stay compact.
func NewID() string { return uuid.Must(uuid.NewV7()).String() }

// TraceParent extracts the W3C traceparent of the span in ctx ("" if none).
func TraceParent(ctx context.Context) string {
	c := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(ctx, c)
	return c.Get("traceparent")
}

// EventMeta fills the header of an event-topic message.
func EventMeta(ctx context.Context, producer, eventType string, aggregateID int64, version int64) *commonv1.EventMeta {
	return &commonv1.EventMeta{
		EventId:          NewID(),
		EventType:        eventType,
		AggregateId:      strconv.FormatInt(aggregateID, 10),
		AggregateVersion: version,
		OccurredAt:       timestamppb.Now(),
		TraceParent:      TraceParent(ctx),
		Producer:         producer,
	}
}

// CommandMeta fills the header of a command-topic message.
func CommandMeta(ctx context.Context, producer, commandType, key string) *commonv1.CommandMeta {
	return &commonv1.CommandMeta{
		CommandId:   NewID(),
		CommandType: commandType,
		Key:         key,
		IssuedAt:    timestamppb.Now(),
		TraceParent: TraceParent(ctx),
		Producer:    producer,
	}
}
