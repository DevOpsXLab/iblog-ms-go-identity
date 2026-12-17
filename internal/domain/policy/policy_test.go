package policy

import (
	"slices"
	"testing"
)

func can(perms ...string) func(string) bool {
	return func(c string) bool { return slices.Contains(perms, c) }
}

func TestDecide(t *testing.T) {
	office := Policy{Name: "office", Resource: "app", Action: "access", Effect: "deny", Priority: 1, Roles: []string{"moderator"},
		Root: &Group{Operator: "and", Conditions: []Condition{{Field: "env.ip", Operator: "not_in", Value: []string{"10.0.0.1"}}}}}
	// Working hours 09:00-18:00: closed before 09:00 or from 18:00.
	hours := Policy{Name: "hours", Resource: "app", Action: "access", Effect: "deny", Priority: 1, Roles: []string{"moderator"},
		Root: &Group{Operator: "or", Conditions: []Condition{
			{Field: "env.time", Operator: "lt", Value: []string{"09:00"}},
			{Field: "env.time", Operator: "gte", Value: []string{"18:00"}},
		}}}
	ps := []Policy{office, hours}
	req := func(roles []string, ip, at string) Request {
		return Request{UserID: 5, Roles: roles, Can: can("app.access"), Resource: "app", Action: "access",
			Env: map[string]any{"ip": ip, "time": at}}
	}
	for _, c := range []struct {
		name string
		r    Request
		want bool
	}{
		{"moderator in office hours", req([]string{"user", "moderator"}, "10.0.0.1", "10:30"), true},
		{"moderator from home", req([]string{"user", "moderator"}, "8.8.8.8", "10:30"), false},
		{"moderator at night", req([]string{"user", "moderator"}, "10.0.0.1", "22:15"), false},
		{"user anywhere (policy not bound)", req([]string{"user"}, "8.8.8.8", "03:00"), true},
		{"no permission, no policy", Request{Roles: []string{"user"}, Can: can(), Resource: "app", Action: "access"}, false},
	} {
		if got := Decide(c.r, ps).Allowed; got != c.want {
			t.Errorf("%s: allowed=%v, want %v (%s)", c.name, got, c.want, Decide(c.r, ps).Reason)
		}
	}
	// Owner policy with a $reference; negated group; a stronger allow tier wins over a weaker deny.
	own := Policy{Name: "own", Resource: "post", Action: "update", Effect: "allow", Priority: 100,
		Root: &Group{Operator: "and", Conditions: []Condition{{Field: "resource.owner_id", Operator: "eq", Value: []string{"$user.id"}}}}}
	r := Request{UserID: 7, Can: can(), Resource: "post", Action: "update", Attrs: map[string]any{"owner_id": int64(7)}}
	if !Decide(r, []Policy{own}).Allowed {
		t.Fatal("owner denied")
	}
	r.Attrs["owner_id"] = int64(8)
	if Decide(r, []Policy{own}).Allowed {
		t.Fatal("stranger allowed")
	}
	neg := Policy{Name: "neg", Resource: "*", Action: "*", Effect: "deny", Priority: 50, Root: &Group{Operator: "and", Negate: true,
		Conditions: []Condition{{Field: "user.roles", Operator: "contains", Value: []string{"vip"}}}}}
	allow := Policy{Name: "first", Resource: "post", Action: "update", Effect: "allow", Priority: 10}
	if !Decide(r, []Policy{neg, allow}).Allowed || Decide(r, []Policy{neg}).Allowed {
		t.Fatal("tiers")
	}
}
