// Package purge is the account-purge saga. identity starts it when the grace
// period ends; every other context deletes or anonymises the user's data and
// acks; when all acks are in, identity deletes the user and emits UserPurged.
package purge

import (
	"context"
	"slices"
	"time"
)

// Participants are the contexts that must ack. Kept here so adding a service
// is a one-line change reviewed with the domain.
var Participants = []string{
	"content", "publication", "engagement", "social",
	"moderation", "notification", "analytics", "media",
}

// Timeout is when an incomplete saga is reported for a human to look at.
const Timeout = 24 * time.Hour

type Saga struct {
	UserID       int64
	Participants []string
	Done         []string
	StartedAt    time.Time
	CompletedAt  *time.Time
}

func Start(userID int64, now time.Time) *Saga {
	return &Saga{UserID: userID, Participants: slices.Clone(Participants), Done: []string{}, StartedAt: now}
}

// Ack records a participant and reports whether the saga just completed.
// Unknown or repeated acks change nothing.
func (s *Saga) Ack(service string, now time.Time) bool {
	if s.CompletedAt != nil || !slices.Contains(s.Participants, service) || slices.Contains(s.Done, service) {
		return false
	}
	s.Done = append(s.Done, service)
	if len(s.Done) == len(s.Participants) {
		s.CompletedAt = &now
		return true
	}
	return false
}

// Pending lists who has not acked yet.
func (s *Saga) Pending() []string {
	var p []string
	for _, x := range s.Participants {
		if !slices.Contains(s.Done, x) {
			p = append(p, x)
		}
	}
	return p
}

type Repository interface {
	Get(ctx context.Context, userID int64) (*Saga, error) // nil, nil when absent
	// Overdue lists sagas started before cutoff that are not complete.
	Overdue(ctx context.Context, cutoff time.Time) ([]*Saga, error)
}
