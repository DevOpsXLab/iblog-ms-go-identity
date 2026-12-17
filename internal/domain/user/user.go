// Package user is the identity context's User aggregate: who a person is,
// how they sign in, and the account lifecycle (register → delete → purge).
package user

import (
	"context"
	"time"

	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/ddd"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/errs"
)

// DeletionGrace is how long a deleted account can be restored by signing in.
const DeletionGrace = 30 * 24 * time.Hour

const RoleAdmin = "admin"

type User struct {
	ddd.AggregateRoot

	id              int64
	username        Username
	email           Email
	emailVerifiedAt *time.Time
	passwordHash    string
	displayName     string
	bio             string
	avatarURL       string
	roles           []string
	pinnedPostID    int64
	deletedAt       *time.Time
	createdAt       time.Time
}

// Register creates a new account. id comes from Repository.NextID so the
// Registered event can carry it before the row exists.
func Register(id int64, username Username, email Email, displayName, passwordHash string, now time.Time) (*User, error) {
	if displayName == "" {
		displayName = string(username)
	}
	if err := checkLen("display_name", displayName, MaxDisplayName); err != nil {
		return nil, err
	}
	u := &User{
		id: id, username: username, email: email, passwordHash: passwordHash,
		displayName: displayName, roles: []string{}, createdAt: now,
	}
	u.Record(Registered{UserID: id, Username: username, Email: email, DisplayName: displayName})
	return u, nil
}

// ProfilePatch changes only the fields that are set.
type ProfilePatch struct {
	DisplayName  *string
	Bio          *string
	AvatarURL    *string
	PinnedPostID *int64
}

func (u *User) UpdateProfile(p ProfilePatch) error {
	if u.deletedAt != nil {
		return errs.Forbidden("user.deleted", "account is scheduled for deletion")
	}
	if p.DisplayName != nil {
		if *p.DisplayName == "" {
			return errs.Invalid("user.display_name_empty", "display name is required")
		}
		if err := checkLen("display_name", *p.DisplayName, MaxDisplayName); err != nil {
			return err
		}
		u.displayName = *p.DisplayName
	}
	if p.Bio != nil {
		if err := checkLen("bio", *p.Bio, MaxBio); err != nil {
			return err
		}
		u.bio = *p.Bio
	}
	if p.AvatarURL != nil {
		if err := checkLen("avatar_url", *p.AvatarURL, MaxAvatarURL); err != nil {
			return err
		}
		if err := checkURL("avatar_url", *p.AvatarURL); err != nil {
			return err
		}
		u.avatarURL = *p.AvatarURL
	}
	if p.PinnedPostID != nil {
		u.pinnedPostID = *p.PinnedPostID
	}
	u.Record(ProfileUpdated{
		UserID: u.id, Username: u.username, DisplayName: u.displayName,
		Bio: u.bio, AvatarURL: u.avatarURL, PinnedPostID: u.pinnedPostID,
	})
	return nil
}

// UnpinPost clears the pin when content reports the post gone.
func (u *User) UnpinPost(postID int64) {
	if u.pinnedPostID != postID || postID == 0 {
		return
	}
	u.pinnedPostID = 0
	u.Record(ProfileUpdated{
		UserID: u.id, Username: u.username, DisplayName: u.displayName,
		Bio: u.bio, AvatarURL: u.avatarURL,
	})
}

func (u *User) VerifyEmail(now time.Time) {
	if u.emailVerifiedAt != nil {
		return
	}
	u.emailVerifiedAt = &now
	u.Record(EmailVerified{UserID: u.id})
}

// ChangePassword stores a new hash (the caller has checked the old password
// or a reset token and signs every session out).
func (u *User) ChangePassword(hash string) {
	u.passwordHash = hash
	u.Record(PasswordChanged{UserID: u.id})
}

// RequestDeletion starts the grace period and returns when purge is due.
func (u *User) RequestDeletion(now time.Time) (time.Time, error) {
	if u.deletedAt != nil {
		return u.deletedAt.Add(DeletionGrace), errs.Conflict("user.already_deleted", "deletion already requested")
	}
	u.deletedAt = &now
	purgeAt := now.Add(DeletionGrace)
	u.Record(DeletionRequested{UserID: u.id, PurgeAt: purgeAt})
	return purgeAt, nil
}

// CancelDeletion restores an account inside the grace period (on sign-in).
func (u *User) CancelDeletion() {
	if u.deletedAt == nil {
		return
	}
	u.deletedAt = nil
	u.Record(DeletionCancelled{UserID: u.id})
}

// PurgeDue reports whether the grace period has ended without a restore.
func (u *User) PurgeDue(now time.Time) bool {
	return u.deletedAt != nil && !now.Before(u.deletedAt.Add(DeletionGrace))
}

// MarkPurged records the final event; the repository then deletes the row.
func (u *User) MarkPurged() { u.Record(Purged{UserID: u.id}) }

func (u *User) ID() int64                   { return u.id }
func (u *User) Username() Username          { return u.username }
func (u *User) Email() Email                { return u.email }
func (u *User) EmailVerifiedAt() *time.Time { return u.emailVerifiedAt }
func (u *User) PasswordHash() string        { return u.passwordHash }
func (u *User) DisplayName() string         { return u.displayName }
func (u *User) Bio() string                 { return u.bio }
func (u *User) AvatarURL() string           { return u.avatarURL }
func (u *User) Roles() []string             { return u.roles }
func (u *User) PinnedPostID() int64         { return u.pinnedPostID }
func (u *User) DeletedAt() *time.Time       { return u.deletedAt }
func (u *User) CreatedAt() time.Time        { return u.createdAt }

// Snapshot is the persisted form; only the repository uses it.
type Snapshot struct {
	ID              int64
	Username        string
	Email           string
	EmailVerifiedAt *time.Time
	PasswordHash    string
	DisplayName     string
	Bio             string
	AvatarURL       string
	Roles           []string
	PinnedPostID    int64
	DeletedAt       *time.Time
	CreatedAt       time.Time
	Version         int64
}

// Rehydrate rebuilds a User from storage without recording events.
func Rehydrate(s Snapshot) *User {
	u := &User{
		id: s.ID, username: Username(s.Username), email: Email(s.Email),
		emailVerifiedAt: s.EmailVerifiedAt, passwordHash: s.PasswordHash,
		displayName: s.DisplayName, bio: s.Bio, avatarURL: s.AvatarURL,
		roles: s.Roles, pinnedPostID: s.PinnedPostID, deletedAt: s.DeletedAt, createdAt: s.CreatedAt,
	}
	u.Restore(s.Version)
	return u
}

// Repository persists users. Save writes the row and the pulled events
// (as outbox messages) in one transaction, using the version for optimistic locking.
type Repository interface {
	NextID(ctx context.Context) (int64, error)
	Save(ctx context.Context, u *User) error
	Delete(ctx context.Context, u *User) error
	ByID(ctx context.Context, id int64) (*User, error)
	// ByLogin finds by username or email.
	ByLogin(ctx context.Context, login string) (*User, error)
	ByIDs(ctx context.Context, ids []int64) ([]*User, error)
	// Search pages users whose username or email starts with prefix, by id.
	Search(ctx context.Context, prefix string, after int64, limit int) ([]*User, error)
}

var ErrNotFound = errs.NotFound("user.not_found", "user not found")
