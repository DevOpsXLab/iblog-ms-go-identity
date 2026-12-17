package application

import (
	"cmp"
	"context"
	"strings"

	"github.com/iBlog/iblog-ms-go-identity/internal/domain/session"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/errs"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/user"
)

func (s *Service) ListSessions(ctx context.Context, userID int64) ([]*session.Session, error) {
	return s.Sessions.Active(ctx, userID, s.Clock.Now())
}

// RevokeSession signs one device out. Its access token lives until it
// expires (minutes); the refresh token stops working now.
func (s *Service) RevokeSession(ctx context.Context, userID int64, id string) error {
	ok, err := s.Sessions.RevokeOwned(ctx, id, userID)
	if err != nil {
		return err
	}
	if !ok {
		return errs.NotFound("session.not_found", "session not found")
	}
	return nil
}

// ListUsers is the admin account search.
func (s *Service) ListUsers(ctx context.Context, admin bool, query string, after int64, limit int) ([]*user.User, error) {
	if !admin {
		return nil, errs.Forbidden("user.admin_only", "admins only")
	}
	return s.Users.Search(ctx, strings.TrimSpace(query), after, min(max(cmp.Or(limit, 20), 1), 100))
}
