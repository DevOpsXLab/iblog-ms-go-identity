// Package accessrules reads the access policies identity publishes to Redis
// and keeps the last good copy in memory, refreshed in the background.
package accessrules

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/iBlog/iblog-ms-go-identity/internal/domain/policy"
)

// Key is where identity publishes the enabled policies (JSON).
const Key = "identity:access_policies"

// Every is how often the policies are read again.
const Every = 10 * time.Second

type Store struct {
	Redis    redis.UniversalClient
	Log      *slog.Logger
	policies atomic.Pointer[[]policy.Policy]
}

// Policies returns the last read policies (none before the first read: the
// callers' permissions decide alone, as before policies existed).
func (s *Store) Policies() []policy.Policy {
	if p := s.policies.Load(); p != nil {
		return *p
	}
	return nil
}

// Run reads now and then every Every until ctx ends. Failures keep the
// last good copy.
func (s *Store) Run(ctx context.Context) {
	t := time.NewTicker(Every)
	defer t.Stop()
	for {
		if err := s.Refresh(ctx); err != nil && ctx.Err() == nil {
			s.Log.WarnContext(ctx, "access policies refresh", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Store) Refresh(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	b, err := s.Redis.Get(ctx, Key).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil // identity has not published yet
	}
	if err != nil {
		return err
	}
	var ps []policy.Policy
	if err := json.Unmarshal(b, &ps); err != nil {
		return err
	}
	s.policies.Store(&ps)
	return nil
}
