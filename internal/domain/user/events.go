package user

import "time"

// Domain events of the User aggregate. Infrastructure maps them to
// iblog.identity.v1 proto messages on identity.user.v1.

type Registered struct {
	UserID      int64
	Username    Username
	Email       Email
	DisplayName string
	AvatarURL   string
}

type ProfileUpdated struct {
	UserID       int64
	Username     Username
	DisplayName  string
	Bio          string
	AvatarURL    string
	PinnedPostID int64
}

type EmailVerified struct{ UserID int64 }

type PasswordChanged struct{ UserID int64 }

type DeletionRequested struct {
	UserID  int64
	PurgeAt time.Time
}

type DeletionCancelled struct{ UserID int64 }

type Purged struct{ UserID int64 }

func (Registered) EventName() string        { return "identity.user.registered" }
func (ProfileUpdated) EventName() string    { return "identity.user.profile_updated" }
func (EmailVerified) EventName() string     { return "identity.user.email_verified" }
func (PasswordChanged) EventName() string   { return "identity.user.password_changed" }
func (DeletionRequested) EventName() string { return "identity.user.deletion_requested" }
func (DeletionCancelled) EventName() string { return "identity.user.deletion_cancelled" }
func (Purged) EventName() string            { return "identity.user.purged" }
