package application

import (
	"cmp"
	"context"
	"slices"
	"strconv"

	"github.com/iBlog/iblog-ms-go-identity/internal/domain/access"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/session"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/errs"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/user"
)

// roleUser is held by every account without being stored.
const roleUser = "user"

// myRoles loads the caller's roles from the database, not the token, so a
// role taken away stops working at once.
func (s *Service) myRoles(ctx context.Context, userID int64) ([]access.Role, error) {
	u, err := s.Users.ByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	names := append([]string{roleUser}, u.Roles()...)
	slices.Sort(names)
	return s.Access.Roles(ctx, slices.Compact(names))
}

// authorize returns nil when the caller holds code.
func (s *Service) authorize(ctx context.Context, userID int64, code string) error {
	roles, err := s.myRoles(ctx, userID)
	if err != nil {
		return err
	}
	return access.Require(roles, code)
}

// audit records an event; a failure is logged, never returned.
func (s *Service) audit(ctx context.Context, actor int64, action, target string, success bool, meta map[string]any) {
	if s.Access == nil {
		return
	}
	if err := s.Access.Record(ctx, access.Event{At: s.Clock.Now(), ActorID: actor, Action: action, Target: target, Success: success, Metadata: meta}); err != nil {
		s.Log.WarnContext(ctx, "audit", "action", action, "err", err)
	}
}

func (s *Service) MyAccess(ctx context.Context, userID int64) ([]access.Role, error) {
	return s.myRoles(ctx, userID)
}

func (s *Service) ListRoles(ctx context.Context, by int64) ([]access.Role, error) {
	if err := s.authorize(ctx, by, access.RoleRead); err != nil {
		return nil, err
	}
	return s.Access.Roles(ctx, nil)
}

func (s *Service) CreateRole(ctx context.Context, by int64, name, title, description string, wildcard bool) (access.Role, error) {
	if err := s.authorize(ctx, by, access.RoleWrite); err != nil {
		return access.Role{}, err
	}
	r, err := access.NewRole(name, title, description, wildcard)
	if err != nil {
		return access.Role{}, err
	}
	if err := s.Access.CreateRole(ctx, r); err != nil {
		return access.Role{}, err
	}
	s.audit(ctx, by, "role.create", r.Name, true, map[string]any{"wildcard": wildcard})
	return r, nil
}

func (s *Service) DeleteRole(ctx context.Context, by int64, name string) error {
	if err := s.authorize(ctx, by, access.RoleWrite); err != nil {
		return err
	}
	ok, err := s.Access.DeleteRole(ctx, name)
	if err != nil {
		return err
	}
	if !ok {
		return errs.NotFound("access.role_not_found", "no such role, or it is a system role")
	}
	s.audit(ctx, by, "role.delete", name, true, nil)
	return nil
}

func (s *Service) SetPermission(ctx context.Context, by int64, role, code string, grant bool) error {
	if err := s.authorize(ctx, by, access.RoleWrite); err != nil {
		return err
	}
	if err := access.CheckCode(code); err != nil {
		return err
	}
	action, do := "role.revoke", s.Access.Revoke
	if grant {
		action, do = "role.grant", s.Access.Grant
	}
	if err := do(ctx, role, code); err != nil {
		return err
	}
	s.audit(ctx, by, action, role, true, map[string]any{"permission": code})
	return nil
}

func (s *Service) ListPermissions(ctx context.Context, by int64) ([]access.Permission, error) {
	if err := s.authorize(ctx, by, access.PermissionRead); err != nil {
		return nil, err
	}
	return s.Access.Permissions(ctx)
}

func (s *Service) ListPolicies(ctx context.Context, by int64, role string) ([]access.Policy, error) {
	if err := s.authorize(ctx, by, access.PolicyRead); err != nil {
		return nil, err
	}
	return s.Access.Policies(ctx, role)
}

func (s *Service) SavePolicy(ctx context.Context, by int64, p access.Policy) (access.Policy, error) {
	if err := s.authorize(ctx, by, access.PolicyWrite); err != nil {
		return access.Policy{}, err
	}
	if err := p.Validate(); err != nil {
		return access.Policy{}, err
	}
	action := "policy.update"
	if p.ID == "" {
		action = "policy.create"
	}
	if err := s.Access.SavePolicy(ctx, &p); err != nil {
		return access.Policy{}, err
	}
	s.audit(ctx, by, action, p.ID, true, map[string]any{"name": p.Name})
	s.publishSoon(ctx)
	return p, nil
}

func (s *Service) DeletePolicy(ctx context.Context, by int64, id string) error {
	if err := s.authorize(ctx, by, access.PolicyWrite); err != nil {
		return err
	}
	ok, err := s.Access.DeletePolicy(ctx, id)
	if err != nil {
		return err
	}
	if !ok {
		return errs.NotFound("access.policy_not_found", "policy not found")
	}
	s.audit(ctx, by, "policy.delete", id, true, nil)
	s.publishSoon(ctx)
	return nil
}

func (s *Service) UserSessions(ctx context.Context, by, userID int64) ([]*session.Session, error) {
	if err := s.authorize(ctx, by, access.SessionRead); err != nil {
		return nil, err
	}
	return s.Sessions.Active(ctx, userID, s.Clock.Now())
}

func (s *Service) RevokeUserSessions(ctx context.Context, by, userID int64) error {
	if err := s.authorize(ctx, by, access.SessionRevoke); err != nil {
		return err
	}
	if err := s.logoutAll(ctx, userID); err != nil {
		return err
	}
	s.audit(ctx, by, "session.revoke_all", strconv.FormatInt(userID, 10), true, nil)
	return nil
}

func (s *Service) Audit(ctx context.Context, by, actorID int64, limit int) ([]access.Event, error) {
	if err := s.authorize(ctx, by, access.AuditRead); err != nil {
		return nil, err
	}
	return s.Access.Audit(ctx, actorID, min(max(cmp.Or(limit, 100), 1), 500))
}

// grant is what the user's access token carries: roles, the permissions
// they grant ("*" for a wildcard role) and whether the email is confirmed.
// Services authorize from it, so a role change applies at the next token.
func (s *Service) grant(ctx context.Context, u *user.User) access.Grant {
	g := access.Grant{Roles: u.Roles(), Verified: u.EmailVerifiedAt() != nil}
	if s.Access == nil {
		return g
	}
	roles, err := s.myRoles(ctx, u.ID())
	if err != nil {
		// Fail closed: no permissions rather than no token.
		s.Log.WarnContext(ctx, "permissions unavailable", "user_id", u.ID(), "err", err)
		return g
	}
	set := map[string]bool{}
	for _, r := range roles {
		if r.Wildcard {
			g.Perms = []string{"*"}
			return g
		}
		for _, p := range r.Permissions {
			set[p] = true
		}
	}
	for p := range set {
		g.Perms = append(g.Perms, p)
	}
	slices.Sort(g.Perms)
	return g
}

// AccessRules is every role and policy, for internal callers (the gateway).
func (s *Service) AccessRules(ctx context.Context) ([]access.Role, []access.Policy, error) {
	rs, err := s.Access.Roles(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	ps, err := s.Access.Policies(ctx, "")
	return rs, ps, err
}

// PublishPolicies hands every enabled policy to the PolicyFeed. The worker
// runs it periodically, so policies written elsewhere (the importer) and a
// lost feed recover on their own.
func (s *Service) PublishPolicies(ctx context.Context) error {
	if s.Policies == nil {
		return nil
	}
	ps, err := s.Access.Policies(ctx, "")
	if err != nil {
		return err
	}
	enabled := ps[:0]
	for _, p := range ps {
		if p.Enabled {
			enabled = append(enabled, p)
		}
	}
	return s.Policies.Publish(ctx, enabled)
}

// publishSoon publishes after a policy change, so it takes effect now and
// not at the next periodic run. A failure is only logged: that run retries.
func (s *Service) publishSoon(ctx context.Context) {
	if err := s.PublishPolicies(context.WithoutCancel(ctx)); err != nil {
		s.Log.WarnContext(ctx, "publish access policies", "err", err)
	}
}
