package application

import (
	"context"
	"strings"
	"time"

	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/errs"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/token"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/user"
)

var (
	errWrongPassword = errs.Unauthenticated("auth.wrong_password", "current password is wrong")
	errBadToken      = errs.Invalid("auth.token_invalid", "this link is invalid or has expired")
	errTooMany       = errs.Conflict("auth.too_many_emails", "too many emails sent; try again in an hour")
)

// recheck confirms the caller's password before a sensitive change.
func (s *Service) recheck(ctx context.Context, userID int64, password string) (*user.User, error) {
	u, err := s.Users.ByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	ok, err := s.Hasher.Verify(u.PasswordHash(), password)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errWrongPassword
	}
	return u, nil
}

// setPassword stores a new password and signs every session out.
func (s *Service) setPassword(ctx context.Context, u *user.User, password string) error {
	if err := user.CheckPassword(password); err != nil {
		return err
	}
	hash, err := s.Hasher.Hash(password)
	if err != nil {
		return err
	}
	u.ChangePassword(hash)
	if err := s.Users.Save(ctx, u); err != nil {
		return err
	}
	return s.logoutAll(ctx, u.ID())
}

// ChangePassword needs the current password. Other sessions end; the caller
// gets a fresh token pair.
func (s *Service) ChangePassword(ctx context.Context, userID int64, current, next string) (Tokens, error) {
	u, err := s.recheck(ctx, userID, current)
	if err != nil {
		return Tokens{}, err
	}
	if err := s.setPassword(ctx, u, next); err != nil {
		return Tokens{}, err
	}
	s.audit(ctx, userID, "auth.password_changed", "", true, nil)
	return s.issue(ctx, u)
}

// send issues a token of purpose p to u's address, within the hourly cap.
func (s *Service) send(ctx context.Context, u *user.User, p token.Purpose, template string) error {
	now := s.Clock.Now()
	n, err := s.Actions.Recent(ctx, u.ID(), p, now.Add(-time.Hour))
	if err != nil {
		return err
	}
	if n >= token.MaxPerHour {
		return errTooMany
	}
	t, raw := token.New(u.ID(), p, now)
	return s.Actions.Issue(ctx, t, token.Email{
		UserID: u.ID(), To: string(u.Email()), Template: template,
		Vars: map[string]string{"username": string(u.Username()), "token": raw},
	})
}

// SendEmailVerification mails a confirmation link (no-op when verified).
func (s *Service) SendEmailVerification(ctx context.Context, userID int64) error {
	u, err := s.Users.ByID(ctx, userID)
	if err != nil {
		return err
	}
	if u.EmailVerifiedAt() != nil {
		return nil
	}
	if strings.HasSuffix(string(u.Email()), ".invalid") {
		return errs.Invalid("user.email_placeholder", "add a real email address first")
	}
	return s.send(ctx, u, token.VerifyEmail, "verify_email")
}

func (s *Service) VerifyEmail(ctx context.Context, raw string) (*user.User, error) {
	uid, ok, err := s.Actions.Consume(ctx, token.Hash(raw), token.VerifyEmail, s.Clock.Now())
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errBadToken
	}
	u, err := s.Users.ByID(ctx, uid)
	if err != nil {
		return nil, err
	}
	u.VerifyEmail(s.Clock.Now())
	if err := s.Users.Save(ctx, u); err != nil {
		return nil, err
	}
	s.Cache.Invalidate(ctx, uid)
	return u, nil
}

// RequestPasswordReset mails a reset link. It answers the same whether or
// not the address exists, and stays silent when the hourly cap is hit.
func (s *Service) RequestPasswordReset(ctx context.Context, email string) error {
	em, err := user.NewEmail(email)
	if err != nil {
		return nil
	}
	u, err := s.Users.ByLogin(ctx, string(em))
	if errs.Is(err, "user.not_found") {
		return nil
	}
	if err != nil {
		return err
	}
	if err := s.send(ctx, u, token.ResetPassword, "reset_password"); err != nil && !errs.Is(err, "auth.too_many_emails") {
		return err
	}
	return nil
}

// ResetPassword sets a new password from a mailed token and signs every
// session out. MFA stays on: the next sign-in still needs a code.
func (s *Service) ResetPassword(ctx context.Context, raw, password string) error {
	if err := user.CheckPassword(password); err != nil {
		return err
	}
	uid, ok, err := s.Actions.Consume(ctx, token.Hash(raw), token.ResetPassword, s.Clock.Now())
	if err != nil {
		return err
	}
	if !ok {
		return errBadToken
	}
	u, err := s.Users.ByID(ctx, uid)
	if err != nil {
		return err
	}
	return s.setPassword(ctx, u, password)
}

// StartMfa begins enrolment after a password check.
func (s *Service) StartMfa(ctx context.Context, userID int64, password string) (secret, uri string, err error) {
	u, err := s.recheck(ctx, userID, password)
	if err != nil {
		return "", "", err
	}
	return s.MFA.Enroll(ctx, userID, string(u.Username()))
}

func (s *Service) ConfirmMfa(ctx context.Context, userID int64, code string) ([]string, error) {
	return s.MFA.Confirm(ctx, userID, code, s.Clock.Now())
}

// requireCode checks a TOTP or backup code for a user with MFA on.
func (s *Service) requireCode(ctx context.Context, userID int64, code string) error {
	required, ok, err := s.MFA.Check(ctx, userID, code, s.Clock.Now())
	if err != nil {
		return err
	}
	if !required {
		return errs.Conflict("mfa.not_enabled", "two-factor authentication is off")
	}
	if !ok {
		return errs.Unauthenticated("auth.mfa_invalid", "authentication code is not valid")
	}
	return nil
}

// DisableMfa needs both the password and a current code.
func (s *Service) DisableMfa(ctx context.Context, userID int64, password, code string) error {
	if _, err := s.recheck(ctx, userID, password); err != nil {
		return err
	}
	if err := s.requireCode(ctx, userID, code); err != nil {
		return err
	}
	return s.MFA.Disable(ctx, userID)
}

func (s *Service) RegenerateBackupCodes(ctx context.Context, userID int64, code string) ([]string, error) {
	if err := s.requireCode(ctx, userID, code); err != nil {
		return nil, err
	}
	return s.MFA.RegenerateBackupCodes(ctx, userID)
}

// MfaStatus is GET /me/mfa: on or off, since when, backup codes left.
func (s *Service) MfaStatus(ctx context.Context, userID int64) (*time.Time, int, error) {
	return s.MFA.Status(ctx, userID)
}
