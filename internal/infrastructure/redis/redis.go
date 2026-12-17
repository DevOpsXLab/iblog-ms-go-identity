// Package redis holds identity's Redis-backed adapters.
package redis

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strconv"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/iBlog/iblog-ms-go-identity/internal/domain/access"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/session"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/cachex"
)

// UserKey is the cache key of a user's proto view.
func UserKey(id int64) string { return "user:" + strconv.FormatInt(id, 10) }

// Revocations writes identity:revoked_before:{uid}. The gateway rejects
// access tokens whose iat is earlier. It lives as long as a refresh token
// could, after which no token issued before it can exist.
type Revocations struct{ Cache *cachex.Cache }

func (r Revocations) RevokeBefore(ctx context.Context, userID int64, t time.Time) error {
	k := r.Cache.Key("revoked_before:" + strconv.FormatInt(userID, 10))
	return r.Cache.Client().Set(ctx, k, t.Unix(), session.TTL).Err()
}

// UserCache drops cached user views. Failures are logged, not returned: the
// TTL bounds staleness and the write already succeeded.
type UserCache struct {
	Cache *cachex.Cache
	Log   *slog.Logger
}

func (c UserCache) Invalidate(ctx context.Context, userID int64) {
	if err := c.Cache.Del(ctx, UserKey(userID)); err != nil {
		c.Log.WarnContext(ctx, "cache invalidate", "user_id", userID, "err", err)
	}
}

// Attempts counts failed sign-ins under identity:attempts:{key}. The window
// starts at the first failure (EXPIRE NX) and ends on its own.
type Attempts struct{ Cache *cachex.Cache }

func (a Attempts) key(k string) string { return a.Cache.Key("attempts:" + k) }

func (a Attempts) Count(ctx context.Context, k string) (int, error) {
	n, err := a.Cache.Client().Get(ctx, a.key(k)).Int()
	if errors.Is(err, goredis.Nil) {
		return 0, nil
	}
	return n, err
}

func (a Attempts) Fail(ctx context.Context, k string, window time.Duration) error {
	p := a.Cache.Client().TxPipeline()
	p.Incr(ctx, a.key(k))
	p.ExpireNX(ctx, a.key(k), window)
	_, err := p.Exec(ctx)
	return err
}

func (a Attempts) Clear(ctx context.Context, k string) error {
	return a.Cache.Client().Del(ctx, a.key(k)).Err()
}

// PolicyKey holds the enabled access policies as JSON, under identity's
// prefix (identity:access_policies). Every service that authorizes reads
// it; the shape is the contract:
//
//	[{"name","resource","action","effect","priority","roles","root"}]
const PolicyKey = "access_policies"

// PolicyFeed publishes policies to PolicyKey. No TTL: readers keep the last
// copy, and the worker rewrites it every 30 seconds.
type PolicyFeed struct{ Cache *cachex.Cache }

type policyJSON struct {
	Name     string        `json:"name"`
	Resource string        `json:"resource"`
	Action   string        `json:"action"`
	Effect   string        `json:"effect"`
	Priority int           `json:"priority"`
	Roles    []string      `json:"roles,omitempty"`
	Root     *access.Group `json:"root,omitempty"`
}

func (f PolicyFeed) Publish(ctx context.Context, ps []access.Policy) error {
	out := make([]policyJSON, len(ps))
	for i, p := range ps {
		out[i] = policyJSON{Name: p.Name, Resource: p.Resource, Action: p.Action, Effect: p.Effect,
			Priority: p.Priority, Roles: p.Roles, Root: p.Root}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return err
	}
	return f.Cache.Client().Set(ctx, f.Cache.Key(PolicyKey), b, 0).Err()
}
