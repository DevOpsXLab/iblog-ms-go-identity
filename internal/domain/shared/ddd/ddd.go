// Package ddd holds the building blocks every bounded context shares:
// aggregate roots that record domain events, and the event contract.
// Nothing here knows about proto, Kafka or Postgres.
package ddd

import "time"

// Event is a fact the domain recorded. Infrastructure maps it to proto.
type Event interface {
	// EventName is "<context>.<entity>.<verb>", e.g. "identity.user.registered".
	EventName() string
}

// AggregateRoot is embedded by every aggregate. It tracks the version used
// for optimistic locking and the events raised since the last save.
type AggregateRoot struct {
	version int64
	events  []Event
}

// Record queues an event and bumps the version.
func (a *AggregateRoot) Record(e Event) {
	a.events = append(a.events, e)
	a.version++
}

// PullEvents returns the queued events and clears them. Repositories call it
// inside the save transaction to fill the outbox.
func (a *AggregateRoot) PullEvents() []Event {
	ev := a.events
	a.events = nil
	return ev
}

// Changed reports whether events were recorded since the last save.
func (a *AggregateRoot) Changed() bool { return len(a.events) > 0 }

// Version is the version after all recorded events.
func (a *AggregateRoot) Version() int64 { return a.version }

// OriginalVersion is the version the aggregate was loaded at.
func (a *AggregateRoot) OriginalVersion() int64 { return a.version - int64(len(a.events)) }

// Restore sets the version when rebuilding an aggregate from storage.
func (a *AggregateRoot) Restore(version int64) { a.version = version }

// Clock is injected so domain logic stays testable.
type Clock interface{ Now() time.Time }

// SystemClock is the real clock, in UTC.
type SystemClock struct{}

func (SystemClock) Now() time.Time { return time.Now().UTC() }
