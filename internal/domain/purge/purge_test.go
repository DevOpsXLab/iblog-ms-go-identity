package purge

import (
	"testing"
	"time"
)

func TestSagaCompletesOnceAllAck(t *testing.T) {
	now := time.Now()
	s := Start(1, now)
	for i, p := range Participants {
		done := s.Ack(p, now)
		if last := i == len(Participants)-1; done != last {
			t.Fatalf("ack %s: done=%v", p, done)
		}
		if s.Ack(p, now) {
			t.Fatalf("repeat ack %s completed saga", p)
		}
	}
	if s.CompletedAt == nil || len(s.Pending()) != 0 {
		t.Fatal("saga not complete")
	}
	if s.Ack("stranger", now) {
		t.Fatal("unknown participant completed saga")
	}
}
