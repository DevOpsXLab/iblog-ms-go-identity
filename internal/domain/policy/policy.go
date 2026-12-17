// Package policy decides ABAC policies the way the monolith's Guard did:
//
//  1. Enabled policies matching (resource, action), bound to none or one of
//     the subject's roles, whose condition tree holds, are sorted by priority
//     (lower number = stronger).
//  2. The strongest tier decides; inside it DENY overrides ALLOW.
//  3. No policy matched: RBAC decides (the subject's permissions).
package policy

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// MaxDepth bounds the condition tree; deeper trees evaluate to false.
const MaxDepth = 8

type Condition struct {
	Field    string   `json:"field"`
	Operator string   `json:"operator"`
	Value    []string `json:"value"`
}

type Group struct {
	Operator   string      `json:"operator"` // and | or
	Negate     bool        `json:"negate,omitempty"`
	Conditions []Condition `json:"conditions"`
	Groups     []Group     `json:"groups,omitempty"`
}

// Policy is one rule. The JSON shape is what identity publishes.
type Policy struct {
	Name     string   `json:"name"`
	Resource string   `json:"resource"` // "*" matches any
	Action   string   `json:"action"`   // "*" matches any
	Effect   string   `json:"effect"`   // allow | deny
	Priority int      `json:"priority"`
	Roles    []string `json:"roles,omitempty"` // empty: every subject
	Root     *Group   `json:"root,omitempty"`
}

// Request is one question: may Subject do Action on Resource here and now?
type Request struct {
	UserID   int64
	Roles    []string
	Can      func(code string) bool // RBAC fallback
	Resource string
	Action   string
	// Attrs are resource.* attributes; Env are env.* (ip, time "HH:MM",
	// weekday, date).
	Attrs, Env map[string]any
}

type Decision struct {
	Allowed bool
	Reason  string
	// Policy names the policy that decided; "" when RBAC did.
	Policy string
}

// Denied reports whether a policy (not a missing permission) refused.
func (d Decision) Denied() bool { return !d.Allowed && d.Policy != "" }

// Decide applies policies (any order) to r.
func Decide(r Request, policies []Policy) Decision {
	var matched []Policy
	for _, p := range policies {
		if p.matches(r) {
			matched = append(matched, p)
		}
	}
	if len(matched) > 0 {
		sort.SliceStable(matched, func(i, j int) bool { return matched[i].Priority < matched[j].Priority })
		top := matched[0].Priority
		for _, p := range matched {
			if p.Priority != top {
				break
			}
			if p.Effect == "deny" {
				return Decision{Reason: "denied by policy " + p.Name, Policy: p.Name}
			}
		}
		return Decision{Allowed: true, Reason: "allowed by policy " + matched[0].Name, Policy: matched[0].Name}
	}
	if r.Can != nil && r.Can(r.Resource+"."+r.Action) {
		return Decision{Allowed: true, Reason: "granted by role"}
	}
	return Decision{Reason: "no matching permission or policy"}
}

func (p Policy) matches(r Request) bool {
	if (p.Resource != "*" && p.Resource != r.Resource) || (p.Action != "*" && p.Action != r.Action) {
		return false
	}
	if len(p.Roles) > 0 && !slices.ContainsFunc(p.Roles, func(x string) bool { return slices.Contains(r.Roles, x) }) {
		return false
	}
	return p.Root == nil || p.Root.holds(r, 0)
}

func (g Group) holds(r Request, depth int) bool {
	if depth > MaxDepth {
		return false
	}
	var result bool
	if g.Operator == "or" {
		for _, c := range g.Conditions {
			if c.holds(r) {
				result = true
				break
			}
		}
		for i := 0; !result && i < len(g.Groups); i++ {
			result = g.Groups[i].holds(r, depth+1)
		}
	} else {
		result = true
		for _, c := range g.Conditions {
			if !c.holds(r) {
				result = false
				break
			}
		}
		for i := 0; result && i < len(g.Groups); i++ {
			result = g.Groups[i].holds(r, depth+1)
		}
	}
	return result != g.Negate
}

func (r Request) lookup(path string) (any, bool) {
	scope, key, _ := strings.Cut(path, ".")
	switch scope {
	case "user", "subject":
		switch key {
		case "id":
			return r.UserID, true
		case "roles":
			out := make([]any, len(r.Roles))
			for i, v := range r.Roles {
				out[i] = v
			}
			return out, true
		}
	case "resource":
		if key == "type" {
			return r.Resource, true
		}
		v, ok := r.Attrs[key]
		return v, ok && v != nil
	case "env":
		v, ok := r.Env[key]
		return v, ok && v != nil
	}
	return nil, false
}

func (r Request) operand(v string) (any, bool) {
	if strings.HasPrefix(v, "$") {
		return r.lookup(v[1:])
	}
	return v, true
}

func (c Condition) holds(r Request) bool {
	left, ok := r.lookup(c.Field)
	if !ok || len(c.Value) == 0 {
		return false
	}
	switch c.Operator {
	case "in", "not_in":
		found := false
		for _, v := range c.Value {
			right, ok := r.operand(v)
			if ok && (equal(left, right) || contains(right, left)) {
				found = true
				break
			}
		}
		return found == (c.Operator == "in")
	}
	right, ok := r.operand(c.Value[0])
	if !ok {
		return false
	}
	switch c.Operator {
	case "eq":
		return equal(left, right)
	case "ne":
		return !equal(left, right)
	case "contains":
		return contains(left, right)
	case "gt", "gte", "lt", "lte":
		return compare(c.Operator, left, right)
	}
	return false
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case string:
		f, err := strconv.ParseFloat(n, 64)
		return f, err == nil
	}
	return 0, false
}

func equal(a, b any) bool {
	fa, okA := toFloat(a)
	fb, okB := toFloat(b)
	if okA && okB {
		return fa == fb
	}
	return fmt.Sprint(a) == fmt.Sprint(b)
}

func contains(list, v any) bool {
	switch l := list.(type) {
	case []any:
		for _, x := range l {
			if equal(x, v) {
				return true
			}
		}
	case []string:
		for _, x := range l {
			if equal(x, v) {
				return true
			}
		}
	case string:
		s, ok := v.(string)
		return ok && strings.Contains(l, s)
	}
	return false
}

// compare orders numbers, else strings lexically (RFC 3339 times, "HH:MM").
func compare(op string, a, b any) bool {
	fa, okA := toFloat(a)
	fb, okB := toFloat(b)
	if !okA || !okB {
		sa, okA := a.(string)
		sb, okB := b.(string)
		if !okA || !okB {
			return false
		}
		fa, fb = float64(strings.Compare(sa, sb)), 0
	}
	switch op {
	case "gt":
		return fa > fb
	case "gte":
		return fa >= fb
	case "lt":
		return fa < fb
	case "lte":
		return fa <= fb
	}
	return false
}
