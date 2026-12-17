package grpcapi

import (
	"context"
	"encoding/json"

	"google.golang.org/protobuf/types/known/timestamppb"

	identityv1 "github.com/iBlog/iblog-ms-go-identity/gen/iblog/identity/v1"
	"github.com/iBlog/iblog-ms-go-identity/internal/application"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/access"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/session"
	"github.com/iBlog/iblog-ms-go-identity/internal/interfaces/grpcx"
)

// AccessServer exposes the access-control context as AccessService.
type AccessServer struct {
	identityv1.UnimplementedAccessServiceServer
	App *application.Service
}

func roleProto(r access.Role) *identityv1.Role {
	out := &identityv1.Role{Name: r.Name, Title: r.Title, Description: r.Description, IsSystem: r.System, Wildcard: r.Wildcard}
	for _, code := range r.Permissions {
		out.Permissions = append(out.Permissions, permissionProto(access.Permission{Code: code}))
	}
	return out
}

func permissionProto(p access.Permission) *identityv1.Permission {
	res, act := p.Split()
	return &identityv1.Permission{Resource: res, Action: act, Description: p.Description, Code: p.Code}
}

func policyProto(p access.Policy) *identityv1.Policy {
	out := &identityv1.Policy{Id: p.ID, Name: p.Name, Resource: p.Resource, Action: p.Action, Effect: p.Effect,
		Priority: int32(p.Priority), Enabled: p.Enabled, Roles: p.Roles}
	if p.Root != nil {
		b, _ := json.Marshal(p.Root)
		out.RootJson = string(b)
	}
	return out
}

func roles(rs []access.Role) []*identityv1.Role {
	out := make([]*identityv1.Role, len(rs))
	for i, r := range rs {
		out[i] = roleProto(r)
	}
	return out
}

func sessions(ss []*session.Session) []*identityv1.Session {
	out := make([]*identityv1.Session, len(ss))
	for i, x := range ss {
		out[i] = &identityv1.Session{Id: x.ID, CreatedAt: timestamppb.New(x.CreatedAt), ExpiresAt: timestamppb.New(x.ExpiresAt)}
	}
	return out
}

func (s *AccessServer) GetMyAccess(ctx context.Context, _ *identityv1.GetMyAccessRequest) (*identityv1.GetMyAccessResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	rs, err := s.App.MyAccess(ctx, c.UserID)
	if err != nil {
		return nil, err
	}
	return &identityv1.GetMyAccessResponse{Roles: roles(rs)}, nil
}

func (s *AccessServer) ListRoles(ctx context.Context, _ *identityv1.ListRolesRequest) (*identityv1.ListRolesResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	rs, err := s.App.ListRoles(ctx, c.UserID)
	if err != nil {
		return nil, err
	}
	return &identityv1.ListRolesResponse{Roles: roles(rs)}, nil
}

func (s *AccessServer) CreateRole(ctx context.Context, r *identityv1.CreateRoleRequest) (*identityv1.CreateRoleResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	role, err := s.App.CreateRole(ctx, c.UserID, r.GetName(), r.GetTitle(), r.GetDescription(), r.GetWildcard())
	if err != nil {
		return nil, err
	}
	return &identityv1.CreateRoleResponse{Role: roleProto(role)}, nil
}

func (s *AccessServer) DeleteRole(ctx context.Context, r *identityv1.DeleteRoleRequest) (*identityv1.DeleteRoleResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	return &identityv1.DeleteRoleResponse{}, s.App.DeleteRole(ctx, c.UserID, r.GetName())
}

func (s *AccessServer) GrantPermission(ctx context.Context, r *identityv1.GrantPermissionRequest) (*identityv1.GrantPermissionResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	return &identityv1.GrantPermissionResponse{}, s.App.SetPermission(ctx, c.UserID, r.GetRole(), r.GetCode(), true)
}

func (s *AccessServer) RevokePermission(ctx context.Context, r *identityv1.RevokePermissionRequest) (*identityv1.RevokePermissionResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	return &identityv1.RevokePermissionResponse{}, s.App.SetPermission(ctx, c.UserID, r.GetRole(), r.GetCode(), false)
}

func (s *AccessServer) ListPermissions(ctx context.Context, _ *identityv1.ListPermissionsRequest) (*identityv1.ListPermissionsResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	ps, err := s.App.ListPermissions(ctx, c.UserID)
	if err != nil {
		return nil, err
	}
	out := make([]*identityv1.Permission, len(ps))
	for i, p := range ps {
		out[i] = permissionProto(p)
	}
	return &identityv1.ListPermissionsResponse{Permissions: out}, nil
}

func (s *AccessServer) ListPolicies(ctx context.Context, r *identityv1.ListPoliciesRequest) (*identityv1.ListPoliciesResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	ps, err := s.App.ListPolicies(ctx, c.UserID, r.GetRole())
	if err != nil {
		return nil, err
	}
	out := make([]*identityv1.Policy, len(ps))
	for i, p := range ps {
		out[i] = policyProto(p)
	}
	return &identityv1.ListPoliciesResponse{Policies: out}, nil
}

func (s *AccessServer) SavePolicy(ctx context.Context, r *identityv1.SavePolicyRequest) (*identityv1.SavePolicyResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	in := r.GetPolicy()
	root, err := access.ParseRoot(in.GetRootJson())
	if err != nil {
		return nil, err
	}
	p, err := s.App.SavePolicy(ctx, c.UserID, access.Policy{
		ID: in.GetId(), Name: in.GetName(), Resource: in.GetResource(), Action: in.GetAction(), Effect: in.GetEffect(),
		Priority: int(in.GetPriority()), Enabled: in.GetEnabled(), Roles: in.GetRoles(), Root: root,
	})
	if err != nil {
		return nil, err
	}
	return &identityv1.SavePolicyResponse{Policy: policyProto(p)}, nil
}

func (s *AccessServer) DeletePolicy(ctx context.Context, r *identityv1.DeletePolicyRequest) (*identityv1.DeletePolicyResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	return &identityv1.DeletePolicyResponse{}, s.App.DeletePolicy(ctx, c.UserID, r.GetId())
}

func (s *AccessServer) ListUserSessions(ctx context.Context, r *identityv1.ListUserSessionsRequest) (*identityv1.ListUserSessionsResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	ss, err := s.App.UserSessions(ctx, c.UserID, r.GetUserId())
	if err != nil {
		return nil, err
	}
	return &identityv1.ListUserSessionsResponse{Sessions: sessions(ss)}, nil
}

func (s *AccessServer) RevokeUserSessions(ctx context.Context, r *identityv1.RevokeUserSessionsRequest) (*identityv1.RevokeUserSessionsResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	return &identityv1.RevokeUserSessionsResponse{}, s.App.RevokeUserSessions(ctx, c.UserID, r.GetUserId())
}

func (s *AccessServer) ListAudit(ctx context.Context, r *identityv1.ListAuditRequest) (*identityv1.ListAuditResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	es, err := s.App.Audit(ctx, c.UserID, r.GetActorId(), int(r.GetLimit()))
	if err != nil {
		return nil, err
	}
	out := make([]*identityv1.AuditEvent, len(es))
	for i, e := range es {
		meta, _ := json.Marshal(e.Metadata)
		out[i] = &identityv1.AuditEvent{Id: e.ID, OccurredAt: timestamppb.New(e.At), ActorId: e.ActorID, Action: e.Action,
			Target: e.Target, Success: e.Success, Ip: e.IP, UserAgent: e.Agent, MetadataJson: string(meta)}
	}
	return &identityv1.ListAuditResponse{Events: out}, nil
}

// GetAccessRules is internal: grpcx admits it only with the service token.
func (s *AccessServer) GetAccessRules(ctx context.Context, _ *identityv1.GetAccessRulesRequest) (*identityv1.GetAccessRulesResponse, error) {
	rs, ps, err := s.App.AccessRules(ctx)
	if err != nil {
		return nil, err
	}
	out := &identityv1.GetAccessRulesResponse{Roles: roles(rs)}
	for _, p := range ps {
		if p.Enabled {
			out.Policies = append(out.Policies, policyProto(p))
		}
	}
	return out, nil
}
