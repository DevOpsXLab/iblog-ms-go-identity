package application_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/iBlog/iblog-ms-go-identity/internal/application"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/errs"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/user"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/crypto"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/postgres"
	"github.com/iBlog/iblog-ms-go-identity/internal/testkit"
	"github.com/iBlog/iblog-ms-go-identity/migrations"
)

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func TestStanding(t *testing.T) {
	pool := testkit.Postgres(t, migrations.FS)
	ctx := context.Background()
	aead, _ := crypto.NewAEAD(make([]byte, 32))
	clk := &clock{now: time.Now().UTC()}
	svc := &application.Service{
		Users: &postgres.Users{Pool: pool}, Sessions: &postgres.Sessions{Pool: pool}, Purges: &postgres.Purges{Pool: pool},
		Sanctions: &postgres.Sanctions{Pool: pool},
		Hasher:    crypto.Argon2{}, Tokens: issuer{}, MFA: &crypto.MFA{Pool: pool, AEAD: aead}, Actions: &postgres.Tokens{Pool: pool},
		Revocations: &revocations{}, Cache: cache{}, Clock: clk, Log: slog.Default(),
	}
	login := func(name string) (application.Tokens, error) {
		_, tk, err := svc.Login(ctx, application.LoginInput{Login: name, Password: "password-1"})
		return tk, err
	}
	u, tk, err := svc.Register(ctx, application.RegisterInput{Username: "spam", Email: "spam@example.com", Password: "password-1"})
	if err != nil {
		t.Fatal(err)
	}

	// Ban: no new sign-in, no refresh.
	t0 := clk.now
	if err := svc.UserSanctioned(ctx, u.ID(), nil, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := login("spam"); !errs.Is(err, "auth.suspended") {
		t.Fatalf("banned login: %v", err)
	}
	if _, err := svc.Refresh(ctx, tk.Refresh); err == nil {
		t.Fatal("banned user refreshed")
	}
	// Lift, then a late redelivery of the older ban must not re-ban.
	if err := svc.SanctionLifted(ctx, u.ID(), t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := svc.UserSanctioned(ctx, u.ID(), nil, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := login("spam"); err != nil {
		t.Fatalf("after lift: %v", err)
	}
	// A suspension ends by itself.
	until := clk.now.Add(time.Hour)
	_ = svc.UserSanctioned(ctx, u.ID(), &until, t0.Add(2*time.Second))
	if _, err := login("spam"); !errs.Is(err, "auth.suspended") {
		t.Fatalf("suspended login: %v", err)
	}
	clk.now = clk.now.Add(2 * time.Hour)
	if _, err := login("spam"); err != nil {
		t.Fatalf("after suspension: %v", err)
	}

	// Inside the grace period sign-in restores; after it the purge owns the account.
	if _, err := svc.RequestDeletion(ctx, u.ID(), "password-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := login("spam"); err != nil {
		t.Fatalf("restore in grace: %v", err)
	}
	if _, err := svc.RequestDeletion(ctx, u.ID(), "password-1"); err != nil {
		t.Fatal(err)
	}
	clk.now = clk.now.Add(user.DeletionGrace + time.Minute)
	if _, err := login("spam"); !errs.Is(err, "auth.account_deleted") {
		t.Fatalf("login after grace: %v", err)
	}
}
