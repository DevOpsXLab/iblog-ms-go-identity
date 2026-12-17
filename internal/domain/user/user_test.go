package user

import (
	"testing"
	"time"

	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/errs"
)

var t0 = time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)

func newUser(t *testing.T) *User {
	t.Helper()
	un, _ := NewUsername("Ali_99")
	em, _ := NewEmail(" Ali@Example.com ")
	u, err := Register(7, un, em, "", "hash", t0)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestRegister(t *testing.T) {
	u := newUser(t)
	if u.Username() != "ali_99" || u.Email() != "ali@example.com" || u.DisplayName() != "ali_99" {
		t.Fatalf("got %q %q %q", u.Username(), u.Email(), u.DisplayName())
	}
	ev := u.PullEvents()
	if len(ev) != 1 || ev[0].(Registered).UserID != 7 {
		t.Fatalf("events = %#v", ev)
	}
	if u.Version() != 1 || u.OriginalVersion() != 1 {
		t.Fatalf("version = %d/%d", u.Version(), u.OriginalVersion())
	}
}

func TestValueObjects(t *testing.T) {
	for _, s := range []string{"ab", "has space", "admin", "x!y"} {
		if _, err := NewUsername(s); errs.KindOf(err) != errs.KindInvalid {
			t.Errorf("NewUsername(%q) err = %v", s, err)
		}
	}
	for _, s := range []string{"nope", "a@", "Name <a@b.c>"} {
		if _, err := NewEmail(s); err == nil {
			t.Errorf("NewEmail(%q) accepted", s)
		}
	}
	if CheckPassword("short") == nil || CheckPassword("long enough") != nil {
		t.Error("password policy")
	}
}

func TestDeletionLifecycle(t *testing.T) {
	u := newUser(t)
	u.PullEvents()

	purgeAt, err := u.RequestDeletion(t0)
	if err != nil || !purgeAt.Equal(t0.Add(DeletionGrace)) {
		t.Fatalf("purgeAt=%v err=%v", purgeAt, err)
	}
	if _, err := u.RequestDeletion(t0); !errs.Is(err, "user.already_deleted") {
		t.Fatalf("second request err = %v", err)
	}
	if u.PurgeDue(t0.Add(DeletionGrace - time.Second)) {
		t.Fatal("due before grace ends")
	}
	if !u.PurgeDue(t0.Add(DeletionGrace)) {
		t.Fatal("not due after grace")
	}
	if err := u.UpdateProfile(ProfilePatch{}); errs.KindOf(err) != errs.KindForbidden {
		t.Fatalf("update while deleted err = %v", err)
	}

	u.CancelDeletion()
	if u.PurgeDue(t0.Add(2 * DeletionGrace)) {
		t.Fatal("due after cancel")
	}
	ev := u.PullEvents()
	if len(ev) != 2 {
		t.Fatalf("events = %#v", ev)
	}
	if _, ok := ev[1].(DeletionCancelled); !ok {
		t.Fatalf("last event = %#v", ev[1])
	}
}

func TestUpdateProfile(t *testing.T) {
	u := newUser(t)
	u.PullEvents()
	name, bio := "Ali", "hello"
	if err := u.UpdateProfile(ProfilePatch{DisplayName: &name, Bio: &bio}); err != nil {
		t.Fatal(err)
	}
	empty := ""
	if err := u.UpdateProfile(ProfilePatch{DisplayName: &empty}); err == nil {
		t.Fatal("empty display name accepted")
	}
	ev := u.PullEvents()
	if len(ev) != 1 || ev[0].(ProfileUpdated).Bio != "hello" {
		t.Fatalf("events = %#v", ev)
	}
}

func TestCheckURL(t *testing.T) {
	for _, ok := range []string{"", "https://x.io/a.png", "http://x.io", "/v1/uploads/a.png", "/api/uploads/b.jpg"} {
		if err := checkURL("u", ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"javascript:alert(1)", "data:text/html,x", "//evil.io/x", "ftp://x.io", "JaVaScRiPt:alert(1)", "https://"} {
		if err := checkURL("u", bad); !errs.Is(err, "user.u_invalid") {
			t.Errorf("%q accepted: %v", bad, err)
		}
	}
}
