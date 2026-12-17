package access

import (
	"testing"

	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/errs"
)

func TestRolesAndPolicies(t *testing.T) {
	mod := Role{Name: "moderator", Permissions: []string{"post.update"}}
	admin := Role{Name: "admin", Wildcard: true}
	if !Can([]Role{mod}, "post.update") || Can([]Role{mod}, "role.write") || !Can([]Role{mod, admin}, "role.write") {
		t.Fatal("grants")
	}
	if err := Require(nil, "audit.read"); !errs.Is(err, "access.denied") {
		t.Fatalf("require: %v", err)
	}
	if _, err := NewRole("Bad Name", "", "", false); !errs.Is(err, "access.role_name_invalid") {
		t.Fatalf("name: %v", err)
	}
	if err := CheckCode("post"); err == nil {
		t.Fatal("code without action accepted")
	}
	root, err := ParseRoot(`{"operator":"and","conditions":[{"field":"env.ip","operator":"not_in","value":["10.0.0.1"]}]}`)
	if err != nil {
		t.Fatal(err)
	}
	p := Policy{Name: " office only ", Resource: "app", Action: "access", Effect: "deny", Root: root}
	if err := p.Validate(); err != nil || p.Name != "office only" {
		t.Fatalf("valid policy: %v %q", err, p.Name)
	}
	p.Root.Conditions[0].Operator = "like"
	if err := p.Validate(); err == nil {
		t.Fatal("unknown operator accepted")
	}
	p.Root, p.Effect = nil, "maybe"
	if err := p.Validate(); err == nil {
		t.Fatal("bad effect accepted")
	}
}
