// Package access is identity's access-control context (the monolith's
// Guard): roles that hold permissions, ABAC policies, and the audit trail.
// A user holds roles by name (user.Roles); a wildcard role holds every
// permission.
package access

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/errs"
)

// Permission codes the access API itself checks.
const (
	RoleRead       = "role.read"
	RoleWrite      = "role.write"
	PermissionRead = "permission.read"
	PolicyRead     = "policy.read"
	PolicyWrite    = "policy.write"
	SessionRead    = "session.read"
	SessionRevoke  = "session.revoke"
	AuditRead      = "audit.read"
)

// Grant is what an access token says about its user.
type Grant struct {
	Roles    []string
	Perms    []string // "*" for a wildcard role
	Verified bool     // email confirmed
	// SessionID is the refresh session the token belongs to, so a session
	// list can mark "this device".
	SessionID string
}

type Permission struct {
	Code        string // "resource.action"
	Description string
}

// Split returns the permission's resource and action.
func (p Permission) Split() (resource, action string) {
	resource, action, _ = strings.Cut(p.Code, ".")
	return resource, action
}

type Role struct {
	Name, Title, Description string
	System, Wildcard         bool
	Permissions              []string // codes, sorted
}

// Grants reports whether the role holds code.
func (r Role) Grants(code string) bool {
	return r.Wildcard || slices.Contains(r.Permissions, code)
}

var (
	roleName = regexp.MustCompile(`^[a-z0-9_-]{2,64}$`)
	permCode = regexp.MustCompile(`^[a-z0-9_]+\.[a-z0-9_]+$`)
)

// NewRole validates a role a person creates (never a system one).
func NewRole(name, title, description string, wildcard bool) (Role, error) {
	if !roleName.MatchString(name) {
		return Role{}, errs.Invalid("access.role_name_invalid", "role name must match ^[a-z0-9_-]{2,64}$")
	}
	if len(title) > 100 || len(description) > 500 {
		return Role{}, errs.Invalid("access.role_too_long", "title or description is too long")
	}
	return Role{Name: name, Title: strings.TrimSpace(title), Description: strings.TrimSpace(description), Wildcard: wildcard}, nil
}

// CheckCode validates a permission code.
func CheckCode(code string) error {
	if !permCode.MatchString(code) {
		return errs.Invalid("access.permission_invalid", "permission must be resource.action")
	}
	return nil
}

// Can reports whether any of roles grants code.
func Can(roles []Role, code string) bool {
	return slices.ContainsFunc(roles, func(r Role) bool { return r.Grants(code) })
}

// Require is Can as an error.
func Require(roles []Role, code string) error {
	if !Can(roles, code) {
		return errs.Forbidden("access.denied", "missing permission %s", code)
	}
	return nil
}

var operators = []string{"eq", "ne", "gt", "lt", "gte", "lte", "in", "not_in", "contains"}

// Condition and Group are the ABAC condition tree.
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

func (g Group) check(depth int) error {
	if depth > 8 {
		return errs.Invalid("access.policy_too_deep", "condition groups nest too deeply")
	}
	if g.Operator != "and" && g.Operator != "or" {
		return errs.Invalid("access.policy_invalid", "group operator must be and or or")
	}
	for _, c := range g.Conditions {
		if c.Field == "" || !slices.Contains(operators, c.Operator) {
			return errs.Invalid("access.policy_invalid", "condition needs a field and a known operator")
		}
	}
	for _, sub := range g.Groups {
		if err := sub.check(depth + 1); err != nil {
			return err
		}
	}
	return nil
}

type Policy struct {
	ID               string
	Name             string
	Resource, Action string
	Effect           string // allow | deny
	Priority         int
	Enabled          bool
	Roles            []string // empty: everyone
	Root             *Group
}

// Validate checks a policy before it is saved.
func (p *Policy) Validate() error {
	p.Name = strings.TrimSpace(p.Name)
	switch {
	case p.Name == "" || len(p.Name) > 200:
		return errs.Invalid("access.policy_invalid", "policy needs a name up to 200 characters")
	case p.Resource == "" || p.Action == "":
		return errs.Invalid("access.policy_invalid", "policy needs a resource and an action")
	case p.Effect != "allow" && p.Effect != "deny":
		return errs.Invalid("access.policy_invalid", "effect must be allow or deny")
	}
	if p.Root != nil {
		return p.Root.check(0)
	}
	return nil
}

// ParseRoot decodes a condition tree from JSON ("" means none).
func ParseRoot(s string) (*Group, error) {
	if strings.TrimSpace(s) == "" || s == "null" {
		return nil, nil
	}
	var g Group
	if err := json.Unmarshal([]byte(s), &g); err != nil {
		return nil, errs.Invalid("access.policy_invalid", "condition tree is not valid JSON")
	}
	return &g, nil
}

// Event is one audit entry.
type Event struct {
	ID        string
	At        time.Time
	ActorID   int64
	Action    string
	Target    string
	Success   bool
	IP, Agent string
	Metadata  map[string]any
}

type Repository interface {
	// Roles returns the named roles (all when names is nil) with permissions.
	Roles(ctx context.Context, names []string) ([]Role, error)
	CreateRole(ctx context.Context, r Role) error
	// DeleteRole removes a non-system role; false when absent or system.
	DeleteRole(ctx context.Context, name string) (bool, error)
	Grant(ctx context.Context, role, code string) error
	Revoke(ctx context.Context, role, code string) error
	Permissions(ctx context.Context) ([]Permission, error)
	// Policies lists policies by priority; with role, those bound to it plus
	// global ones.
	Policies(ctx context.Context, role string) ([]Policy, error)
	SavePolicy(ctx context.Context, p *Policy) error
	DeletePolicy(ctx context.Context, id string) (bool, error)
	Record(ctx context.Context, e Event) error
	Audit(ctx context.Context, actorID int64, limit int) ([]Event, error)
}
