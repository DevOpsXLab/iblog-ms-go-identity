// Package application holds identity's use cases. It orchestrates the domain
// through ports; it knows nothing about gRPC, Kafka or SQL.
package application

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/iBlog/iblog-ms-go-identity/internal/domain/access"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/purge"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/session"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/ddd"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/errs"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/token"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/user"
)

type Service struct {
	Users       user.Repository
	Sessions    session.Repository
	Purges      PurgeStore
	Sanctions   Sanctions
	Hasher      PasswordHasher
	Tokens      TokenIssuer
	MFA         MFA
	Actions     token.Repository
	Revocations Revocations
	Attempts    Attempts
	Access      access.Repository
	Policies    PolicyFeed
	Cache       UserCache
	Clock       ddd.Clock
	Log         *slog.Logger

	dummyOnce sync.Once
	dummy     string
}

// Tokens is an access/refresh pair handed to the client.
type Tokens struct {
	Access         string
	AccessExpires  time.Time
	Refresh        string
	RefreshExpires time.Time
}

var errBadCredentials = errs.Unauthenticated("auth.bad_credentials", "wrong username or password")

// Lockout: after MaxFailures wrong passwords or MFA codes within
// LockWindow, the account (or the unknown login) is refused until the
// window ends. Counted per account, so rotating IPs does not help; short,
// so an attacker cannot keep a victim out for long.
const (
	MaxFailures = 10
	LockWindow  = 15 * time.Minute
)

var errLocked = errs.TooMany("auth.locked", "too many failed attempts, try again in 15 minutes")

// attemptKey is the user when the login resolves, else the login itself, so
// unknown names lock the same way known ones do.
func attemptKey(u *user.User, login string) string {
	if u != nil {
		return "user:" + strconv.FormatInt(u.ID(), 10)
	}
	return "login:" + strings.ToLower(strings.TrimSpace(login))
}

func (s *Service) locked(ctx context.Context, key string) error {
	if s.Attempts == nil {
		return nil
	}
	n, err := s.Attempts.Count(ctx, key)
	if err != nil {
		s.Log.WarnContext(ctx, "lockout check unavailable", "err", err)
		return nil
	}
	if n >= MaxFailures {
		return errLocked
	}
	return nil
}

// failed records a failure and returns err.
func (s *Service) failed(ctx context.Context, key string, err error) error {
	if s.Attempts != nil {
		if ferr := s.Attempts.Fail(ctx, key, LockWindow); ferr != nil {
			s.Log.WarnContext(ctx, "lockout record unavailable", "err", ferr)
		}
	}
	return err
}

func (s *Service) succeeded(ctx context.Context, key string) {
	if s.Attempts != nil {
		if err := s.Attempts.Clear(ctx, key); err != nil {
			s.Log.WarnContext(ctx, "lockout clear unavailable", "err", err)
		}
	}
}

var (
	errSuspended = errs.Forbidden("auth.suspended", "this account is suspended")
	errDeleted   = errs.Unauthenticated("auth.account_deleted", "this account has been deleted")
)

// checkStanding refuses accounts that are past their deletion grace period
// (the purge saga owns them now) or under an active sanction.
func (s *Service) checkStanding(ctx context.Context, u *user.User, now time.Time) error {
	if u.PurgeDue(now) {
		return errDeleted
	}
	banned, err := s.Sanctions.Active(ctx, u.ID(), now)
	if err != nil {
		return err
	}
	if banned {
		return errSuspended
	}
	return nil
}

type RegisterInput struct {
	Username, Email, Password, DisplayName string
}

func (s *Service) Register(ctx context.Context, in RegisterInput) (*user.User, Tokens, error) {
	un, err := user.NewUsername(in.Username)
	if err != nil {
		return nil, Tokens{}, err
	}
	em, err := user.NewEmail(in.Email)
	if err != nil {
		return nil, Tokens{}, err
	}
	if err := user.CheckPassword(in.Password); err != nil {
		return nil, Tokens{}, err
	}
	hash, err := s.Hasher.Hash(in.Password)
	if err != nil {
		return nil, Tokens{}, err
	}
	id, err := s.Users.NextID(ctx)
	if err != nil {
		return nil, Tokens{}, err
	}
	u, err := user.Register(id, un, em, in.DisplayName, hash, s.Clock.Now())
	if err != nil {
		return nil, Tokens{}, err
	}
	if err := s.Users.Save(ctx, u); err != nil {
		return nil, Tokens{}, err // repository maps unique violations to Conflict
	}
	// Best effort: the user can ask for another link.
	if err := s.send(ctx, u, token.VerifyEmail, "verify_email"); err != nil {
		s.Log.WarnContext(ctx, "verification email", "user", u.ID(), "err", err)
	}
	t, err := s.issue(ctx, u)
	return u, t, err
}

type LoginInput struct {
	Login, Password, MFACode string
}

func (s *Service) Login(ctx context.Context, in LoginInput) (*user.User, Tokens, error) {
	u, err := s.Users.ByLogin(ctx, in.Login)
	if errs.Is(err, "user.not_found") {
		key := attemptKey(nil, in.Login)
		if err := s.locked(ctx, key); err != nil {
			return nil, Tokens{}, err
		}
		// Spend the same time as a real check so timing does not reveal accounts.
		_, _ = s.Hasher.Verify(s.dummyHash(), in.Password)
		s.audit(ctx, 0, "auth.login", in.Login, false, map[string]any{"reason": "unknown_login"})
		return nil, Tokens{}, s.failed(ctx, key, errBadCredentials)
	}
	if err != nil {
		return nil, Tokens{}, err
	}
	key := attemptKey(u, in.Login)
	if err := s.locked(ctx, key); err != nil {
		return nil, Tokens{}, err
	}
	ok, err := s.Hasher.Verify(u.PasswordHash(), in.Password)
	if err != nil {
		return nil, Tokens{}, err
	}
	if !ok {
		s.audit(ctx, u.ID(), "auth.login", string(u.Username()), false, map[string]any{"reason": "bad_password"})
		return nil, Tokens{}, s.failed(ctx, key, errBadCredentials)
	}
	now := s.Clock.Now()
	if err := s.checkStanding(ctx, u, now); err != nil {
		return nil, Tokens{}, err
	}
	required, mfaOK, err := s.MFA.Check(ctx, u.ID(), in.MFACode, now)
	if err != nil {
		return nil, Tokens{}, err
	}
	if required && in.MFACode == "" {
		// Hand back a short-lived ticket so the code can be sent on its own
		// (LoginMFA) without the password again.
		t, raw := token.New(u.ID(), token.MFALogin, now)
		if err := s.Actions.Store(ctx, t); err != nil {
			return nil, Tokens{}, err
		}
		return nil, Tokens{}, &MFARequired{Ticket: raw}
	}
	if required && !mfaOK {
		return nil, Tokens{}, s.failed(ctx, key, errMFAInvalid)
	}
	s.succeeded(ctx, key)
	s.audit(ctx, u.ID(), "auth.login", string(u.Username()), true, nil)
	return s.signIn(ctx, u)
}

// MFARequired is Login's answer when the account has MFA and no code was
// sent: Ticket goes to LoginMFA with the code.
type MFARequired struct{ Ticket string }

func (e *MFARequired) Error() string { return "auth.mfa_required: enter your authentication code" }

func (e *MFARequired) Unwrap() error {
	return errs.Unauthenticated("auth.mfa_required", "enter your authentication code")
}

var errMFAInvalid = errs.Unauthenticated("auth.mfa_invalid", "authentication code is not valid")

// LoginMFA finishes a Login that answered MFARequired. A wrong code keeps
// the ticket (the user may retype); a right one uses it up.
func (s *Service) LoginMFA(ctx context.Context, ticket, code string) (*user.User, Tokens, error) {
	now := s.Clock.Now()
	expired := errs.Unauthenticated("auth.mfa_expired", "sign in again")
	uid, ok, err := s.Actions.Lookup(ctx, token.Hash(ticket), token.MFALogin, now)
	if err != nil {
		return nil, Tokens{}, err
	}
	if !ok {
		return nil, Tokens{}, expired
	}
	u, err := s.Users.ByID(ctx, uid)
	if err != nil {
		return nil, Tokens{}, err
	}
	if err := s.checkStanding(ctx, u, now); err != nil {
		return nil, Tokens{}, err
	}
	// Wrong codes count toward the same lockout as wrong passwords, so a
	// ticket cannot be used to guess codes.
	key := attemptKey(u, "")
	if err := s.locked(ctx, key); err != nil {
		return nil, Tokens{}, err
	}
	if _, mfaOK, err := s.MFA.Check(ctx, uid, code, now); err != nil {
		return nil, Tokens{}, err
	} else if code == "" || !mfaOK {
		return nil, Tokens{}, s.failed(ctx, key, errMFAInvalid)
	}
	if _, ok, err := s.Actions.Consume(ctx, token.Hash(ticket), token.MFALogin, now); err != nil {
		return nil, Tokens{}, err
	} else if !ok {
		return nil, Tokens{}, expired // used meanwhile
	}
	s.succeeded(ctx, key)
	return s.signIn(ctx, u)
}

// signIn issues tokens; signing in during the grace period restores the account.
func (s *Service) signIn(ctx context.Context, u *user.User) (*user.User, Tokens, error) {
	if u.DeletedAt() != nil {
		u.CancelDeletion()
		if err := s.Users.Save(ctx, u); err != nil {
			return nil, Tokens{}, err
		}
		s.Cache.Invalidate(ctx, u.ID())
	}
	t, err := s.issue(ctx, u)
	return u, t, err
}

func (s *Service) Refresh(ctx context.Context, refresh string) (Tokens, error) {
	old, err := s.Sessions.ByTokenHash(ctx, hashToken(refresh))
	if err != nil {
		return Tokens{}, err
	}
	now := s.Clock.Now()
	if old == nil || !old.Active(now) {
		return Tokens{}, errs.Unauthenticated("auth.refresh_invalid", "session expired, sign in again")
	}
	u, err := s.Users.ByID(ctx, old.UserID)
	if err != nil {
		return Tokens{}, err
	}
	if err := s.checkStanding(ctx, u, now); err != nil {
		return Tokens{}, err
	}
	raw, next := newSession(u.ID(), now)
	rotated, err := s.Sessions.Rotate(ctx, old.ID, next)
	if err != nil {
		return Tokens{}, err
	}
	if !rotated {
		// The token was used twice: assume it leaked and end every session.
		s.Log.WarnContext(ctx, "refresh token reuse", "user_id", u.ID())
		if err := s.logoutAll(ctx, u.ID()); err != nil {
			return Tokens{}, err
		}
		return Tokens{}, errs.Unauthenticated("auth.refresh_reused", "session expired, sign in again")
	}
	g := s.grant(ctx, u)
	g.SessionID = next.ID
	access, exp, err := s.Tokens.Issue(u.ID(), g, now)
	if err != nil {
		return Tokens{}, err
	}
	return Tokens{Access: access, AccessExpires: exp, Refresh: raw, RefreshExpires: next.ExpiresAt}, nil
}

func (s *Service) Logout(ctx context.Context, userID int64, refresh string, all bool) error {
	if all {
		return s.logoutAll(ctx, userID)
	}
	sess, err := s.Sessions.ByTokenHash(ctx, hashToken(refresh))
	if err != nil || sess == nil || sess.UserID != userID {
		return err
	}
	return s.Sessions.Revoke(ctx, sess.ID)
}

func (s *Service) logoutAll(ctx context.Context, userID int64) error {
	if err := s.Sessions.RevokeAll(ctx, userID); err != nil {
		return err
	}
	return s.Revocations.RevokeBefore(ctx, userID, s.Clock.Now())
}

func (s *Service) GetUser(ctx context.Context, id int64) (*user.User, error) {
	return s.Users.ByID(ctx, id)
}

func (s *Service) GetUserByUsername(ctx context.Context, name string) (*user.User, error) {
	un, err := user.NewUsername(name)
	if err != nil {
		return nil, user.ErrNotFound
	}
	return s.Users.ByLogin(ctx, string(un))
}

func (s *Service) GetUsers(ctx context.Context, ids []int64) ([]*user.User, error) {
	if len(ids) > 500 {
		return nil, errs.Invalid("user.too_many_ids", "at most 500 ids per call")
	}
	return s.Users.ByIDs(ctx, ids)
}

func (s *Service) UpdateProfile(ctx context.Context, userID int64, p user.ProfilePatch) (*user.User, error) {
	u, err := s.Users.ByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if err := u.UpdateProfile(p); err != nil {
		return nil, err
	}
	if err := s.Users.Save(ctx, u); err != nil {
		return nil, err
	}
	s.Cache.Invalidate(ctx, userID)
	return u, nil
}

// RequestDeletion starts the grace period. The repository also schedules the
// purge command for purgeAt through the outbox (see infrastructure).
func (s *Service) RequestDeletion(ctx context.Context, userID int64, password string) (time.Time, error) {
	u, err := s.recheck(ctx, userID, password)
	if err != nil {
		return time.Time{}, err
	}
	purgeAt, err := u.RequestDeletion(s.Clock.Now())
	if err != nil {
		return purgeAt, err
	}
	if err := s.Users.Save(ctx, u); err != nil {
		return time.Time{}, err
	}
	s.Cache.Invalidate(ctx, userID)
	return purgeAt, s.logoutAll(ctx, userID)
}

// StartPurge handles identity.purge.cmd.v1. The command was scheduled at
// deletion time; if the user came back since, it is a no-op.
func (s *Service) StartPurge(ctx context.Context, userID int64) error {
	u, err := s.Users.ByID(ctx, userID)
	if errs.Is(err, "user.not_found") {
		return nil
	}
	if err != nil {
		return err
	}
	if !u.PurgeDue(s.Clock.Now()) {
		return nil
	}
	return s.Purges.Begin(ctx, purge.Start(userID, s.Clock.Now()))
}

// PurgeStepCompleted handles a participant's ack on account.purge.v1.
func (s *Service) PurgeStepCompleted(ctx context.Context, userID int64, service string) error {
	return s.Purges.Update(ctx, userID, func(sg *purge.Saga) (*user.User, error) {
		if !sg.Ack(service, s.Clock.Now()) {
			return nil, nil
		}
		u, err := s.Users.ByID(ctx, userID)
		if err != nil {
			return nil, err
		}
		u.MarkPurged()
		return u, nil
	})
}

// ReportStuckPurges logs sagas that missed the timeout. Run on a ticker.
func (s *Service) ReportStuckPurges(ctx context.Context) error {
	stuck, err := s.Purges.Overdue(ctx, s.Clock.Now().Add(-purge.Timeout))
	if err != nil {
		return err
	}
	for _, sg := range stuck {
		s.Log.ErrorContext(ctx, "purge saga overdue", "user_id", sg.UserID, "pending", sg.Pending(), "started_at", sg.StartedAt)
	}
	return nil
}

// UserSanctioned handles moderation.v1: a banned or suspended user loses
// every session now, not when the access token expires, and cannot sign in
// again until the sanction ends. at orders redeliveries.
func (s *Service) UserSanctioned(ctx context.Context, userID int64, until *time.Time, at time.Time) error {
	if err := s.Sanctions.Set(ctx, userID, true, until, at); err != nil {
		return err
	}
	return s.logoutAll(ctx, userID)
}

// SanctionLifted lets the user sign in again.
func (s *Service) SanctionLifted(ctx context.Context, userID int64, at time.Time) error {
	return s.Sanctions.Set(ctx, userID, false, nil, at)
}

// PostDeleted clears a profile pin that pointed at the deleted post.
func (s *Service) PostDeleted(ctx context.Context, authorID, postID int64) error {
	u, err := s.Users.ByID(ctx, authorID)
	if errs.Is(err, "user.not_found") {
		return nil
	}
	if err != nil {
		return err
	}
	u.UnpinPost(postID)
	if !u.Changed() {
		return nil
	}
	if err := s.Users.Save(ctx, u); err != nil {
		return err
	}
	s.Cache.Invalidate(ctx, authorID)
	return nil
}

func (s *Service) issue(ctx context.Context, u *user.User) (Tokens, error) {
	now := s.Clock.Now()
	raw, sess := newSession(u.ID(), now)
	g := s.grant(ctx, u)
	g.SessionID = sess.ID
	access, exp, err := s.Tokens.Issue(u.ID(), g, now)
	if err != nil {
		return Tokens{}, err
	}
	if err := s.Sessions.Create(ctx, sess); err != nil {
		return Tokens{}, err
	}
	return Tokens{Access: access, AccessExpires: exp, Refresh: raw, RefreshExpires: sess.ExpiresAt}, nil
}

func newSession(userID int64, now time.Time) (string, *session.Session) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	raw := base64.RawURLEncoding.EncodeToString(b)
	return raw, &session.Session{
		ID: uuid.Must(uuid.NewV7()).String(), UserID: userID,
		TokenHash: hashToken(raw), ExpiresAt: now.Add(session.TTL),
	}
}

func hashToken(raw string) []byte {
	h := sha256.Sum256([]byte(raw))
	return h[:]
}

// dummyHash is a real hash of a throwaway password, so failed logins for
// unknown users cost as much as real ones and timing does not reveal accounts.
func (s *Service) dummyHash() string {
	s.dummyOnce.Do(func() { s.dummy, _ = s.Hasher.Hash("not-a-real-password") })
	return s.dummy
}
