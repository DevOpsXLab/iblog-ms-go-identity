// Package grpcapi exposes identity's use cases as iblog.identity.v1.IdentityService.
package grpcapi

import (
	"cmp"
	"context"
	"errors"
	"strconv"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/iBlog/iblog-ms-go-identity/gen/iblog/common/v1"
	identityv1 "github.com/iBlog/iblog-ms-go-identity/gen/iblog/identity/v1"
	"github.com/iBlog/iblog-ms-go-identity/internal/application"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/errs"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/user"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/cachex"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/redis"
	"github.com/iBlog/iblog-ms-go-identity/internal/interfaces/grpcx"
)

const userTTL = 10 * time.Minute

type Server struct {
	identityv1.UnimplementedIdentityServiceServer
	App   *application.Service
	Cache *cachex.Cache
}

func (s *Server) Register(ctx context.Context, r *identityv1.RegisterRequest) (*identityv1.RegisterResponse, error) {
	u, t, err := s.App.Register(ctx, application.RegisterInput{
		Username: r.GetUsername(), Email: r.GetEmail(), Password: r.GetPassword(), DisplayName: r.GetDisplayName(),
	})
	if err != nil {
		return nil, err
	}
	return &identityv1.RegisterResponse{User: toProto(u, true), Tokens: tokens(t)}, nil
}

func (s *Server) Login(ctx context.Context, r *identityv1.LoginRequest) (*identityv1.LoginResponse, error) {
	u, t, err := s.App.Login(ctx, application.LoginInput{Login: r.GetLogin(), Password: r.GetPassword(), MFACode: r.GetMfaCode()})
	var mfa *application.MFARequired
	if errors.As(err, &mfa) {
		return &identityv1.LoginResponse{MfaToken: mfa.Ticket}, nil
	}
	if err != nil {
		return nil, err
	}
	return &identityv1.LoginResponse{User: toProto(u, true), Tokens: tokens(t)}, nil
}

func (s *Server) LoginMfa(ctx context.Context, r *identityv1.LoginMfaRequest) (*identityv1.LoginMfaResponse, error) {
	u, t, err := s.App.LoginMFA(ctx, r.GetMfaToken(), r.GetCode())
	if err != nil {
		return nil, err
	}
	return &identityv1.LoginMfaResponse{User: toProto(u, true), Tokens: tokens(t)}, nil
}

func (s *Server) Refresh(ctx context.Context, r *identityv1.RefreshRequest) (*identityv1.RefreshResponse, error) {
	t, err := s.App.Refresh(ctx, r.GetRefreshToken())
	if err != nil {
		return nil, err
	}
	return &identityv1.RefreshResponse{Tokens: tokens(t)}, nil
}

func (s *Server) Logout(ctx context.Context, r *identityv1.LogoutRequest) (*identityv1.LogoutResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	return &identityv1.LogoutResponse{}, s.App.Logout(ctx, c.UserID, r.GetRefreshToken(), r.GetAll())
}

func (s *Server) GetUser(ctx context.Context, r *identityv1.GetUserRequest) (*identityv1.GetUserResponse, error) {
	self := false
	if c := grpcx.Claims(ctx); c != nil {
		self = c.UserID == r.GetId()
	}
	if name := r.GetUsername(); name != "" {
		u, err := s.App.GetUserByUsername(ctx, name)
		if err != nil {
			return nil, err
		}
		return &identityv1.GetUserResponse{User: toProto(u, false)}, nil
	}
	if r.GetId() <= 0 {
		return nil, errs.Invalid("user.id_required", "id or username is required")
	}
	if self {
		u, err := s.App.GetUser(ctx, r.GetId())
		if err != nil {
			return nil, err
		}
		return &identityv1.GetUserResponse{User: toProto(u, true)}, nil
	}
	// Public view: cached, never contains email.
	pu, err := cachex.Get(ctx, s.Cache, redis.UserKey(r.GetId()), userTTL, &identityv1.User{},
		func(ctx context.Context) (*identityv1.User, error) {
			u, err := s.App.GetUser(ctx, r.GetId())
			if err != nil {
				return nil, err
			}
			return toProto(u, false), nil
		})
	if err != nil {
		return nil, err
	}
	return &identityv1.GetUserResponse{User: pu}, nil
}

func (s *Server) GetUsers(ctx context.Context, r *identityv1.GetUsersRequest) (*identityv1.GetUsersResponse, error) {
	us, err := s.App.GetUsers(ctx, r.GetIds())
	if err != nil {
		return nil, err
	}
	out := make([]*commonv1.UserRef, 0, len(us))
	for _, u := range us {
		out = append(out, &commonv1.UserRef{Id: u.ID(), Username: string(u.Username()), DisplayName: u.DisplayName(), AvatarUrl: u.AvatarURL()})
	}
	return &identityv1.GetUsersResponse{Users: out}, nil
}

func (s *Server) UpdateProfile(ctx context.Context, r *identityv1.UpdateProfileRequest) (*identityv1.UpdateProfileResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	u, err := s.App.UpdateProfile(ctx, c.UserID, user.ProfilePatch{
		DisplayName: r.DisplayName, Bio: r.Bio, AvatarURL: r.AvatarUrl, PinnedPostID: r.PinnedPostId,
	})
	if err != nil {
		return nil, err
	}
	return &identityv1.UpdateProfileResponse{User: toProto(u, true)}, nil
}

func (s *Server) RequestDeletion(ctx context.Context, r *identityv1.RequestDeletionRequest) (*identityv1.RequestDeletionResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	at, err := s.App.RequestDeletion(ctx, c.UserID, r.GetPassword())
	if err != nil {
		return nil, err
	}
	return &identityv1.RequestDeletionResponse{PurgeAt: timestamppb.New(at)}, nil
}

// toProto maps a user; private fields (email, roles, deletion) only for self.
func toProto(u *user.User, private bool) *identityv1.User {
	p := &identityv1.User{
		Id: u.ID(), Username: string(u.Username()), DisplayName: u.DisplayName(), Bio: u.Bio(),
		AvatarUrl: u.AvatarURL(), PinnedPostId: u.PinnedPostID(), CreatedAt: timestamppb.New(u.CreatedAt()),
		EmailVerified: u.EmailVerifiedAt() != nil,
	}
	if private {
		p.Email = string(u.Email())
		p.Roles = u.Roles()
		if d := u.DeletedAt(); d != nil {
			p.DeletedAt = timestamppb.New(*d)
		}
	}
	return p
}

func tokens(t application.Tokens) *identityv1.TokenPair {
	return &identityv1.TokenPair{
		AccessToken: t.Access, AccessExpiresAt: timestamppb.New(t.AccessExpires),
		RefreshToken: t.Refresh, RefreshExpiresAt: timestamppb.New(t.RefreshExpires),
	}
}

func (s *Server) ChangePassword(ctx context.Context, r *identityv1.ChangePasswordRequest) (*identityv1.ChangePasswordResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	t, err := s.App.ChangePassword(ctx, c.UserID, r.GetCurrentPassword(), r.GetNewPassword())
	if err != nil {
		return nil, err
	}
	return &identityv1.ChangePasswordResponse{Tokens: tokens(t)}, nil
}

func (s *Server) SendEmailVerification(ctx context.Context, _ *identityv1.SendEmailVerificationRequest) (*identityv1.SendEmailVerificationResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	return &identityv1.SendEmailVerificationResponse{}, s.App.SendEmailVerification(ctx, c.UserID)
}

func (s *Server) VerifyEmail(ctx context.Context, r *identityv1.VerifyEmailRequest) (*identityv1.VerifyEmailResponse, error) {
	u, err := s.App.VerifyEmail(ctx, r.GetToken())
	if err != nil {
		return nil, err
	}
	return &identityv1.VerifyEmailResponse{User: toProto(u, true)}, nil
}

func (s *Server) RequestPasswordReset(ctx context.Context, r *identityv1.RequestPasswordResetRequest) (*identityv1.RequestPasswordResetResponse, error) {
	return &identityv1.RequestPasswordResetResponse{}, s.App.RequestPasswordReset(ctx, r.GetEmail())
}

func (s *Server) ResetPassword(ctx context.Context, r *identityv1.ResetPasswordRequest) (*identityv1.ResetPasswordResponse, error) {
	return &identityv1.ResetPasswordResponse{}, s.App.ResetPassword(ctx, r.GetToken(), r.GetNewPassword())
}

func (s *Server) StartMfa(ctx context.Context, r *identityv1.StartMfaRequest) (*identityv1.StartMfaResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	secret, uri, err := s.App.StartMfa(ctx, c.UserID, r.GetPassword())
	if err != nil {
		return nil, err
	}
	return &identityv1.StartMfaResponse{Secret: secret, OtpauthUrl: uri}, nil
}

func (s *Server) ConfirmMfa(ctx context.Context, r *identityv1.ConfirmMfaRequest) (*identityv1.ConfirmMfaResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	codes, err := s.App.ConfirmMfa(ctx, c.UserID, r.GetCode())
	if err != nil {
		return nil, err
	}
	return &identityv1.ConfirmMfaResponse{BackupCodes: codes}, nil
}

func (s *Server) DisableMfa(ctx context.Context, r *identityv1.DisableMfaRequest) (*identityv1.DisableMfaResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	return &identityv1.DisableMfaResponse{}, s.App.DisableMfa(ctx, c.UserID, r.GetPassword(), r.GetCode())
}

func (s *Server) RegenerateBackupCodes(ctx context.Context, r *identityv1.RegenerateBackupCodesRequest) (*identityv1.RegenerateBackupCodesResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	codes, err := s.App.RegenerateBackupCodes(ctx, c.UserID, r.GetCode())
	if err != nil {
		return nil, err
	}
	return &identityv1.RegenerateBackupCodesResponse{BackupCodes: codes}, nil
}

func (s *Server) ListSessions(ctx context.Context, _ *identityv1.ListSessionsRequest) (*identityv1.ListSessionsResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	ss, err := s.App.ListSessions(ctx, c.UserID)
	if err != nil {
		return nil, err
	}
	out := make([]*identityv1.Session, len(ss))
	for i, x := range ss {
		out[i] = &identityv1.Session{Id: x.ID, CreatedAt: timestamppb.New(x.CreatedAt), ExpiresAt: timestamppb.New(x.ExpiresAt), Current: x.ID == c.SessionID}
	}
	return &identityv1.ListSessionsResponse{Sessions: out}, nil
}

func (s *Server) RevokeSession(ctx context.Context, r *identityv1.RevokeSessionRequest) (*identityv1.RevokeSessionResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	return &identityv1.RevokeSessionResponse{}, s.App.RevokeSession(ctx, c.UserID, r.GetId())
}

func (s *Server) ListUsers(ctx context.Context, r *identityv1.ListUsersRequest) (*identityv1.ListUsersResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	var after int64
	if r.GetCursor() != "" {
		if after, err = strconv.ParseInt(r.GetCursor(), 10, 64); err != nil {
			return nil, errs.Invalid("user.cursor_invalid", "cursor is not valid")
		}
	}
	limit := min(max(cmp.Or(int(r.GetLimit()), 20), 1), 100)
	staff, err := grpcx.Authorize(ctx, c, "user", "read", 0)
	if err != nil {
		return nil, err
	}
	us, err := s.App.ListUsers(ctx, staff, r.GetQuery(), after, limit)
	if err != nil {
		return nil, err
	}
	out := &identityv1.ListUsersResponse{Users: make([]*identityv1.User, len(us))}
	for i, u := range us {
		out.Users[i] = toProto(u, true)
	}
	if len(us) == limit {
		out.NextCursor = strconv.FormatInt(us[len(us)-1].ID(), 10)
	}
	return out, nil
}

func (s *Server) GetMfaStatus(ctx context.Context, _ *identityv1.GetMfaStatusRequest) (*identityv1.GetMfaStatusResponse, error) {
	c, err := grpcx.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	at, left, err := s.App.MfaStatus(ctx, c.UserID)
	if err != nil {
		return nil, err
	}
	out := &identityv1.GetMfaStatusResponse{Enabled: at != nil, BackupCodesLeft: int32(left)}
	if at != nil {
		out.EnabledAt = timestamppb.New(*at)
	}
	return out, nil
}
