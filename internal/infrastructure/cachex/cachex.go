// Package cachex is cache-aside over Redis with singleflight, so a cold key
// under load costs one DB read, not one per request. Values are proto.
package cachex

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
	"golang.org/x/sync/singleflight"
	"google.golang.org/protobuf/proto"
)

// Cache prefixes every key with the owning service, so services sharing a
// Redis instance never read each other's keys.
type Cache struct {
	rdb    redis.UniversalClient
	prefix string
	sf     singleflight.Group
}

func New(rdb redis.UniversalClient, service string) *Cache {
	return &Cache{rdb: rdb, prefix: service + ":"}
}

// Get loads key into dst, calling load on a miss and storing its result for ttl.
// A Redis outage degrades to calling load; it never fails the request.
// Concurrent misses share one load. That load runs detached from any one
// caller (bounded by loadTimeout), so a caller that gives up does not fail
// the others; each caller still stops waiting when its own ctx ends. load
// must not depend on who is asking: its result is shared.
func Get[T proto.Message](ctx context.Context, c *Cache, key string, ttl time.Duration, dst T, load func(context.Context) (T, error)) (T, error) {
	k := c.prefix + key
	if b, err := c.rdb.Get(ctx, k).Bytes(); err == nil {
		if proto.Unmarshal(b, dst) == nil {
			return dst, nil
		}
	}
	ch := c.sf.DoChan(k, func() (any, error) {
		lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), loadTimeout)
		defer cancel()
		v, err := load(lctx)
		if err != nil {
			return v, err
		}
		if b, err := proto.Marshal(v); err == nil {
			c.rdb.Set(lctx, k, b, ttl)
		}
		return v, nil
	})
	var zero T
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case r := <-ch:
		if r.Err != nil {
			return zero, r.Err
		}
		return r.Val.(T), nil
	}
}

// loadTimeout bounds a shared load that no caller can cancel.
const loadTimeout = 5 * time.Second

// Del invalidates keys; consumers call it when an event says the data changed.
func (c *Cache) Del(ctx context.Context, keys ...string) error {
	if len(keys) == 0 {
		return nil
	}
	full := make([]string, len(keys))
	for i, k := range keys {
		full[i] = c.prefix + k
	}
	err := c.rdb.Del(ctx, full...).Err()
	if errors.Is(err, redis.Nil) {
		return nil
	}
	return err
}

// Client exposes Redis for service-specific structures (counters, HLL, sets),
// always under the service prefix via Key.
func (c *Cache) Client() redis.UniversalClient { return c.rdb }

// Key returns key with the service prefix.
func (c *Cache) Key(key string) string { return c.prefix + key }
