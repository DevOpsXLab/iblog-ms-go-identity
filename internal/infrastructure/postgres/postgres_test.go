package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/iBlog/iblog-ms-go-identity/internal/domain/purge"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/errs"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/user"
	"github.com/iBlog/iblog-ms-go-identity/internal/testkit"
	"github.com/iBlog/iblog-ms-go-identity/migrations"
)

func setup(t *testing.T) *pgxpool.Pool { return testkit.Postgres(t, migrations.FS) }

func register(t *testing.T, r *Users, name string) *user.User {
	t.Helper()
	ctx := context.Background()
	id, err := r.NextID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	un, _ := user.NewUsername(name)
	em, _ := user.NewEmail(name + "@example.com")
	u, err := user.Register(id, un, em, "", "hash", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Save(ctx, u); err != nil {
		t.Fatal(err)
	}
	return u
}

func outboxCount(t *testing.T, pool *pgxpool.Pool, topic string) int {
	return testkit.Count(t, pool, `SELECT count(*) FROM outbox WHERE topic=$1`, topic)
}

func TestUsersRepository(t *testing.T) {
	pool := setup(t)
	ctx := context.Background()
	r := &Users{Pool: pool}

	u := register(t, r, "ali")
	if n := outboxCount(t, pool, "identity.user.v1"); n != 1 {
		t.Fatalf("outbox rows = %d", n)
	}

	got, err := r.ByLogin(ctx, "ALI@example.com")
	if err != nil || got.ID() != u.ID() {
		t.Fatalf("ByLogin = %v, %v", got, err)
	}

	// Duplicate username is a Conflict, not a 500.
	id, _ := r.NextID(ctx)
	un, _ := user.NewUsername("ali")
	em, _ := user.NewEmail("other@example.com")
	dup, _ := user.Register(id, un, em, "", "hash", time.Now())
	if err := r.Save(ctx, dup); !errs.Is(err, "user.username_taken") {
		t.Fatalf("duplicate save err = %v", err)
	}

	// Optimistic locking: two writers from the same version, second loses.
	a, _ := r.ByID(ctx, u.ID())
	b, _ := r.ByID(ctx, u.ID())
	n1, n2 := "A", "B"
	_ = a.UpdateProfile(user.ProfilePatch{DisplayName: &n1})
	_ = b.UpdateProfile(user.ProfilePatch{DisplayName: &n2})
	if err := r.Save(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := r.Save(ctx, b); !errs.Is(err, "user.concurrent_update") {
		t.Fatalf("stale save err = %v", err)
	}

	// Deletion schedules the purge command for later through the outbox.
	c, _ := r.ByID(ctx, u.ID())
	if _, err := c.RequestDeletion(time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := r.Save(ctx, c); err != nil {
		t.Fatal(err)
	}
	var due time.Time
	if err := pool.QueryRow(ctx, `SELECT available_at FROM outbox WHERE topic='identity.purge.cmd.v1'`).Scan(&due); err != nil {
		t.Fatal(err)
	}
	if time.Until(due) < user.DeletionGrace-time.Hour {
		t.Fatalf("purge command due %v, want ~30 days out", due)
	}
}

func TestPurgeSaga(t *testing.T) {
	pool := setup(t)
	ctx := context.Background()
	users := &Users{Pool: pool}
	store := &Purges{Pool: pool}
	u := register(t, users, "bob")

	s := purge.Start(u.ID(), time.Now())
	if err := store.Begin(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := store.Begin(ctx, s); err != nil { // redelivered command
		t.Fatal(err)
	}
	if n := outboxCount(t, pool, "account.purge.v1"); n != 1 {
		t.Fatalf("PurgeRequested rows = %d, want 1", n)
	}

	for _, p := range purge.Participants {
		err := store.Update(ctx, u.ID(), func(sg *purge.Saga) (*user.User, error) {
			if !sg.Ack(p, time.Now()) {
				return nil, nil
			}
			full, err := users.ByID(ctx, u.ID())
			if err != nil {
				return nil, err
			}
			full.MarkPurged()
			return full, nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := users.ByID(ctx, u.ID()); !errs.Is(err, "user.not_found") {
		t.Fatalf("user still present: %v", err)
	}
	got, _ := store.Get(ctx, u.ID())
	if got == nil || got.CompletedAt == nil {
		t.Fatal("saga not completed")
	}
}
