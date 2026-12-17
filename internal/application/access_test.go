package application_test

import (
	"context"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/iBlog/iblog-ms-go-identity/internal/application"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/access"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/ddd"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/errs"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/crypto"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/postgres"
	"github.com/iBlog/iblog-ms-go-identity/internal/testkit"
	"github.com/iBlog/iblog-ms-go-identity/migrations"
)

type capture struct{ g access.Grant }

func (c *capture) Issue(uid int64, g access.Grant, now time.Time) (string, time.Time, error) {
	c.g = g
	return "t", now.Add(time.Minute), nil
}

func TestAccess(t *testing.T) {
	pool := testkit.Postgres(t, migrations.FS)
	ctx := context.Background()
	aead, _ := crypto.NewAEAD(make([]byte, 32))
	rev := &revocations{}
	svc := &application.Service{
		Users: &postgres.Users{Pool: pool}, Sessions: &postgres.Sessions{Pool: pool}, Purges: &postgres.Purges{Pool: pool},
		Sanctions: &postgres.Sanctions{Pool: pool}, Access: &postgres.Access{Pool: pool},
		Hasher: crypto.Argon2{}, Tokens: issuer{}, MFA: &crypto.MFA{Pool: pool, AEAD: aead}, Actions: &postgres.Tokens{Pool: pool},
		Revocations: rev, Cache: cache{}, Clock: ddd.SystemClock{}, Log: slog.Default(),
	}
	boss, _, err := svc.Register(ctx, application.RegisterInput{Username: "boss", Email: "boss@example.com", Password: "password-1"})
	if err != nil {
		t.Fatal(err)
	}
	joe, _, _ := svc.Register(ctx, application.RegisterInput{Username: "joe", Email: "joe@example.com", Password: "password-1"})

	// Everyone holds "user"; it does not open the access API.
	mine, err := svc.MyAccess(ctx, joe.ID())
	if err != nil || len(mine) != 1 || mine[0].Name != "user" || !access.Can(mine, "post.create") {
		t.Fatalf("my access = %+v %v", mine, err)
	}
	if _, err := svc.ListRoles(ctx, joe.ID()); !errs.Is(err, "access.denied") {
		t.Fatalf("user listed roles: %v", err)
	}
	_, _ = pool.Exec(ctx, `UPDATE users SET roles='{admin}' WHERE id=$1`, boss.ID())

	rs, err := svc.ListRoles(ctx, boss.ID())
	if err != nil || len(rs) != 4 {
		t.Fatalf("roles = %d %v", len(rs), err)
	}
	if _, err := svc.CreateRole(ctx, boss.ID(), "editor", "Editor", "Edits", false); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateRole(ctx, boss.ID(), "editor", "", "", false); !errs.Is(err, "access.role_exists") {
		t.Fatalf("duplicate role: %v", err)
	}
	if err := svc.SetPermission(ctx, boss.ID(), "editor", "post.update", true); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetPermission(ctx, boss.ID(), "editor", "nope.nope", true); !errs.Is(err, "access.not_found") {
		t.Fatalf("unknown permission: %v", err)
	}
	_, _ = pool.Exec(ctx, `UPDATE users SET roles='{editor}' WHERE id=$1`, joe.ID())
	if mine, _ := svc.MyAccess(ctx, joe.ID()); !access.Can(mine, "post.update") {
		t.Fatal("granted permission missing")
	}
	// The token carries the permissions; a wildcard role is "*".
	cap := &capture{}
	svc.Tokens = cap
	_, _, _ = svc.Login(ctx, application.LoginInput{Login: "joe", Password: "password-1"})
	if !slices.Contains(cap.g.Perms, "post.update") || !slices.Contains(cap.g.Perms, "post.create") || slices.Contains(cap.g.Perms, "*") {
		t.Fatalf("joe's perms = %v", cap.g.Perms)
	}
	_, _, _ = svc.Login(ctx, application.LoginInput{Login: "boss", Password: "password-1"})
	if !slices.Equal(cap.g.Perms, []string{"*"}) {
		t.Fatalf("admin perms = %v", cap.g.Perms)
	}
	svc.Tokens = issuer{}
	if err := svc.SetPermission(ctx, boss.ID(), "editor", "post.update", false); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteRole(ctx, boss.ID(), "admin"); !errs.Is(err, "access.role_not_found") {
		t.Fatalf("deleted system role: %v", err)
	}
	if err := svc.DeleteRole(ctx, boss.ID(), "editor"); err != nil {
		t.Fatal(err)
	}

	ps, err := svc.ListPolicies(ctx, boss.ID(), "")
	if err != nil || len(ps) != 6 {
		t.Fatalf("seeded policies = %d %v", len(ps), err)
	}
	root, _ := access.ParseRoot(`{"operator":"and","conditions":[{"field":"env.ip","operator":"not_in","value":["10.0.0.1"]}]}`)
	p, err := svc.SavePolicy(ctx, boss.ID(), access.Policy{Name: "office", Resource: "app", Action: "access", Effect: "deny", Priority: 1, Enabled: true, Roles: []string{"moderator"}, Root: root})
	if err != nil || p.ID == "" {
		t.Fatalf("save: %+v %v", p, err)
	}
	if ps, _ := svc.ListPolicies(ctx, boss.ID(), "moderator"); len(ps) != 7 || ps[0].Name != "office" {
		t.Fatalf("moderator policies = %+v", ps)
	}
	if ps, _ := svc.ListPolicies(ctx, boss.ID(), "user"); len(ps) != 6 {
		t.Fatalf("user policies = %d", len(ps))
	}
	p.Enabled = false
	if _, err := svc.SavePolicy(ctx, boss.ID(), p); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeletePolicy(ctx, boss.ID(), p.ID); err != nil {
		t.Fatal(err)
	}

	if _, _, err := svc.Login(ctx, application.LoginInput{Login: "joe", Password: "password-1"}); err != nil {
		t.Fatal(err)
	}
	if ss, err := svc.UserSessions(ctx, boss.ID(), joe.ID()); err != nil || len(ss) != 3 { // register, the grant check, this login
		t.Fatalf("sessions = %d %v", len(ss), err)
	}
	if err := svc.RevokeUserSessions(ctx, boss.ID(), joe.ID()); err != nil || rev.n != 1 {
		t.Fatalf("revoke: %v %d", err, rev.n)
	}
	if ss, _ := svc.UserSessions(ctx, boss.ID(), joe.ID()); len(ss) != 0 {
		t.Fatalf("sessions left = %d", len(ss))
	}
	events, err := svc.Audit(ctx, boss.ID(), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range events {
		seen[e.Action] = true
	}
	for _, a := range []string{"role.create", "role.grant", "role.revoke", "role.delete", "policy.create", "policy.update", "policy.delete", "auth.login", "session.revoke_all"} {
		if !seen[a] {
			t.Errorf("audit misses %s (have %v)", a, seen)
		}
	}
	if joeOnly, _ := svc.Audit(ctx, boss.ID(), joe.ID(), 10); len(joeOnly) != 2 || joeOnly[0].Action != "auth.login" {
		t.Fatalf("joe's events = %+v", joeOnly)
	}
}
