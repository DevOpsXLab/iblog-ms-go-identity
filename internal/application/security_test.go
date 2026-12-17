package application_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 6238
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/iBlog/iblog-ms-go-identity/internal/application"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/access"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/ddd"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/errs"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/token"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/crypto"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/postgres"
	"github.com/iBlog/iblog-ms-go-identity/internal/testkit"
	"github.com/iBlog/iblog-ms-go-identity/migrations"
)

type issuer struct{}

func (issuer) Issue(uid int64, _ access.Grant, now time.Time) (string, time.Time, error) {
	return fmt.Sprint("access-", uid), now.Add(time.Minute), nil
}

type revocations struct{ n int }

func (r *revocations) RevokeBefore(context.Context, int64, time.Time) error { r.n++; return nil }

type cache struct{}

func (cache) Invalidate(context.Context, int64) {}

func totp(secret string, at time.Time) string {
	key, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(at.Unix()/30))
	h := hmac.New(sha1.New, key)
	h.Write(msg[:])
	sum := h.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1_000_000)
}

func TestAccountSecurity(t *testing.T) {
	pool := testkit.Postgres(t, migrations.FS)
	ctx := context.Background()
	aead, _ := crypto.NewAEAD(make([]byte, 32))
	tokens := &postgres.Tokens{Pool: pool}
	rev := &revocations{}
	svc := &application.Service{
		Users: &postgres.Users{Pool: pool}, Sessions: &postgres.Sessions{Pool: pool}, Purges: &postgres.Purges{Pool: pool},
		Sanctions: &postgres.Sanctions{Pool: pool},
		Hasher:    crypto.Argon2{}, Tokens: issuer{}, MFA: &crypto.MFA{Pool: pool, AEAD: aead}, Actions: tokens,
		Revocations: rev, Cache: cache{}, Clock: ddd.SystemClock{}, Log: slog.Default(),
	}
	emails := func() int {
		return testkit.Count(t, pool, `SELECT count(*) FROM outbox WHERE topic='notification.email.cmd.v1'`)
	}

	u, _, err := svc.Register(ctx, application.RegisterInput{Username: "ali", Email: "ali@example.com", Password: "password-1"})
	if err != nil {
		t.Fatal(err)
	}
	if emails() != 1 {
		t.Fatal("no verification email on register")
	}

	// Verify with a known token; a second use fails.
	tk, raw := token.New(u.ID(), token.VerifyEmail, time.Now())
	if err := tokens.Issue(ctx, tk, token.Email{UserID: u.ID(), To: "ali@example.com", Template: "verify_email"}); err != nil {
		t.Fatal(err)
	}
	if v, err := svc.VerifyEmail(ctx, raw); err != nil || v.EmailVerifiedAt() == nil {
		t.Fatalf("verify: %v", err)
	}
	if _, err := svc.VerifyEmail(ctx, raw); !errs.Is(err, "auth.token_invalid") {
		t.Fatalf("reused token: %v", err)
	}

	// Reset: unknown address is silent; cap holds at MaxPerHour per hour.
	if err := svc.RequestPasswordReset(ctx, "nobody@example.com"); err != nil {
		t.Fatal(err)
	}
	before := emails()
	for range token.MaxPerHour + 2 {
		if err := svc.RequestPasswordReset(ctx, "ALI@example.com"); err != nil {
			t.Fatal(err)
		}
	}
	if got := emails() - before; got != token.MaxPerHour {
		t.Fatalf("reset emails = %d", got)
	}
	rt, rawReset := token.New(u.ID(), token.ResetPassword, time.Now())
	_ = tokens.Issue(ctx, rt, token.Email{UserID: u.ID(), To: "ali@example.com", Template: "reset_password"})
	if err := svc.ResetPassword(ctx, rawReset, "password-2"); err != nil || rev.n != 1 {
		t.Fatalf("reset: %v revocations=%d", err, rev.n)
	}
	if _, _, err := svc.Login(ctx, application.LoginInput{Login: "ali", Password: "password-1"}); err == nil {
		t.Fatal("old password still works")
	}

	// Change password needs the current one.
	if _, err := svc.ChangePassword(ctx, u.ID(), "wrong", "password-3"); !errs.Is(err, "auth.wrong_password") {
		t.Fatalf("change with wrong password: %v", err)
	}
	if _, err := svc.ChangePassword(ctx, u.ID(), "password-2", "password-3"); err != nil {
		t.Fatal(err)
	}

	// MFA: enrol, confirm, login needs a code, backup code works once, disable.
	if _, _, err := svc.StartMfa(ctx, u.ID(), "nope"); !errs.Is(err, "auth.wrong_password") {
		t.Fatalf("start with wrong password: %v", err)
	}
	secret, uri, err := svc.StartMfa(ctx, u.ID(), "password-3")
	if err != nil || !strings.HasPrefix(uri, "otpauth://totp/") {
		t.Fatalf("start: %v %q", err, uri)
	}
	if _, err := svc.ConfirmMfa(ctx, u.ID(), "000000"); !errs.Is(err, "mfa.code_invalid") && totp(secret, time.Now()) != "000000" {
		t.Fatalf("bad code accepted: %v", err)
	}
	codes, err := svc.ConfirmMfa(ctx, u.ID(), totp(secret, time.Now()))
	if err != nil || len(codes) != crypto.BackupCodeCount {
		t.Fatalf("confirm: %v %d", err, len(codes))
	}
	if at, left, err := svc.MfaStatus(ctx, u.ID()); err != nil || at == nil || left != crypto.BackupCodeCount {
		t.Fatalf("status: %v %d %v", at, left, err)
	}
	if _, _, err := svc.StartMfa(ctx, u.ID(), "password-3"); !errs.Is(err, "mfa.already_enabled") {
		t.Fatalf("restart while on: %v", err)
	}
	login := func(code string) error {
		_, _, err := svc.Login(ctx, application.LoginInput{Login: "ali", Password: "password-3", MFACode: code})
		return err
	}
	if err := login(""); !errs.Is(err, "auth.mfa_required") {
		t.Fatalf("login without code: %v", err)
	}
	if err := login(strings.ToUpper(codes[0])); err != nil {
		t.Fatalf("backup code: %v", err)
	}
	if err := login(codes[0]); !errs.Is(err, "auth.mfa_invalid") {
		t.Fatalf("backup code reused: %v", err)
	}
	// Two steps: the password answers with a ticket, the code redeems it.
	var mfa *application.MFARequired
	if err := login(""); !errors.As(err, &mfa) || mfa.Ticket == "" {
		t.Fatalf("no ticket: %v", err)
	}
	if _, _, err := svc.LoginMFA(ctx, mfa.Ticket, "nope"); !errs.Is(err, "auth.mfa_invalid") {
		t.Fatalf("wrong code: %v", err)
	}
	if _, tk, err := svc.LoginMFA(ctx, mfa.Ticket, codes[2]); err != nil || tk.Access == "" {
		t.Fatalf("ticket + code: %v", err) // the wrong code above kept the ticket
	}
	if _, _, err := svc.LoginMFA(ctx, mfa.Ticket, codes[3]); !errs.Is(err, "auth.mfa_expired") {
		t.Fatalf("ticket reused: %v", err)
	}
	if err := svc.DisableMfa(ctx, u.ID(), "password-3", codes[1]); err != nil {
		t.Fatal(err)
	}
	if err := login(""); err != nil {
		t.Fatalf("login after disable: %v", err)
	}
}

func TestSessionsAndAdminSearch(t *testing.T) {
	pool := testkit.Postgres(t, migrations.FS)
	ctx := context.Background()
	aead, _ := crypto.NewAEAD(make([]byte, 32))
	svc := &application.Service{
		Users: &postgres.Users{Pool: pool}, Sessions: &postgres.Sessions{Pool: pool}, Purges: &postgres.Purges{Pool: pool},
		Sanctions: &postgres.Sanctions{Pool: pool},
		Hasher:    crypto.Argon2{}, Tokens: issuer{}, MFA: &crypto.MFA{Pool: pool, AEAD: aead}, Actions: &postgres.Tokens{Pool: pool},
		Revocations: &revocations{}, Cache: cache{}, Clock: ddd.SystemClock{}, Log: slog.Default(),
	}
	u, first, _ := svc.Register(ctx, application.RegisterInput{Username: "ali", Email: "ali@example.com", Password: "password-1"})
	_, _, _ = svc.Login(ctx, application.LoginInput{Login: "ali", Password: "password-1"})
	_, _, _ = svc.Register(ctx, application.RegisterInput{Username: "alibek", Email: "b@example.com", Password: "password-1"})

	ss, err := svc.ListSessions(ctx, u.ID())
	if err != nil || len(ss) != 2 {
		t.Fatalf("sessions = %d %v", len(ss), err)
	}
	if err := svc.RevokeSession(ctx, u.ID()+1, ss[0].ID); !errs.Is(err, "session.not_found") {
		t.Fatalf("revoke other's: %v", err)
	}
	if err := svc.RevokeSession(ctx, u.ID(), ss[0].ID); err != nil {
		t.Fatal(err)
	}
	if ss, _ = svc.ListSessions(ctx, u.ID()); len(ss) != 1 {
		t.Fatalf("after revoke = %d", len(ss))
	}
	_ = first

	if _, err := svc.ListUsers(ctx, false, "ali", 0, 10); !errs.Is(err, "user.admin_only") {
		t.Fatalf("non-admin: %v", err)
	}
	if us, _ := svc.ListUsers(ctx, true, "ALI", 0, 10); len(us) != 2 {
		t.Fatalf("search = %d", len(us))
	}
	if us, _ := svc.ListUsers(ctx, true, "b@", 0, 10); len(us) != 1 {
		t.Fatalf("email search = %d", len(us))
	}
}
