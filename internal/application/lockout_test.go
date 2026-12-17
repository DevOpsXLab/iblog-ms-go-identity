package application_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/iBlog/iblog-ms-go-identity/internal/application"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/ddd"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/errs"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/crypto"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/postgres"
	"github.com/iBlog/iblog-ms-go-identity/internal/testkit"
	"github.com/iBlog/iblog-ms-go-identity/migrations"
)

type attempts map[string]int

func (a attempts) Count(_ context.Context, k string) (int, error)          { return a[k], nil }
func (a attempts) Fail(_ context.Context, k string, _ time.Duration) error { a[k]++; return nil }
func (a attempts) Clear(_ context.Context, k string) error                 { delete(a, k); return nil }

func TestLoginLockout(t *testing.T) {
	pool := testkit.Postgres(t, migrations.FS)
	ctx := context.Background()
	aead, _ := crypto.NewAEAD(make([]byte, 32))
	att := attempts{}
	svc := &application.Service{
		Users: &postgres.Users{Pool: pool}, Sessions: &postgres.Sessions{Pool: pool}, Purges: &postgres.Purges{Pool: pool},
		Sanctions: &postgres.Sanctions{Pool: pool},
		Hasher:    crypto.Argon2{}, Tokens: issuer{}, MFA: &crypto.MFA{Pool: pool, AEAD: aead}, Actions: &postgres.Tokens{Pool: pool},
		Revocations: &revocations{}, Attempts: att, Cache: cache{}, Clock: ddd.SystemClock{}, Log: slog.Default(),
	}
	if _, _, err := svc.Register(ctx, application.RegisterInput{Username: "vali", Email: "vali@example.com", Password: "password-1"}); err != nil {
		t.Fatal(err)
	}
	login := func(name, pw string) error {
		_, _, err := svc.Login(ctx, application.LoginInput{Login: name, Password: pw})
		return err
	}

	// A success clears earlier failures.
	_ = login("vali", "nope")
	if err := login("vali", "password-1"); err != nil || len(att) != 0 {
		t.Fatalf("login: %v, attempts %v", err, att)
	}
	// MaxFailures wrong passwords lock the account, even for the right one.
	for range application.MaxFailures {
		if err := login("vali", "nope"); !errs.Is(err, "auth.bad_credentials") {
			t.Fatalf("wrong password: %v", err)
		}
	}
	if err := login("vali", "password-1"); !errs.Is(err, "auth.locked") {
		t.Fatalf("locked account signed in: %v", err)
	}
	// Unknown logins lock the same way, so lockout does not reveal accounts.
	for range application.MaxFailures {
		_ = login("Ghost ", "x")
	}
	if err := login("ghost", "x"); !errs.Is(err, "auth.locked") {
		t.Fatalf("unknown login: %v", err)
	}
	if errs.KindOf(errLockedProbe(svc)) != errs.KindTooMany {
		t.Fatal("lockout is not KindTooMany")
	}
}

func errLockedProbe(svc *application.Service) error {
	_, _, err := svc.Login(context.Background(), application.LoginInput{Login: "vali", Password: "x"})
	return err
}
