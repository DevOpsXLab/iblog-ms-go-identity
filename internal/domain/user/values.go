package user

import (
	"net/mail"
	"net/url"
	"regexp"
	"strings"

	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/errs"
)

// Username is lower-case letters, digits and underscores, 3–30 long.
type Username string

var usernameRe = regexp.MustCompile(`^[a-z0-9_]{3,30}$`)

// Reserved names would shadow routes or impersonate staff.
var reserved = map[string]bool{"admin": true, "api": true, "me": true, "root": true, "support": true, "settings": true}

func NewUsername(s string) (Username, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if !usernameRe.MatchString(s) {
		return "", errs.Invalid("user.username_invalid", "username must be 3-30 characters: a-z, 0-9 or _")
	}
	if reserved[s] {
		return "", errs.Invalid("user.username_reserved", "username %q is reserved", s)
	}
	return Username(s), nil
}

// Email is a normalised (trimmed, lower-case) address.
type Email string

func NewEmail(s string) (Email, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || len(s) > 254 {
		return "", errs.Invalid("user.email_invalid", "email address is not valid")
	}
	return Email(s), nil
}

// CheckPassword enforces the policy before hashing.
func CheckPassword(p string) error {
	if n := len([]rune(p)); n < 8 || n > 128 {
		return errs.Invalid("user.password_length", "password must be 8-128 characters")
	}
	return nil
}

// Profile text limits.
const (
	MaxDisplayName = 50
	MaxBio         = 160
	MaxAvatarURL   = 500
)

func checkLen(field string, s string, max int) error {
	if len([]rune(s)) > max {
		return errs.Invalid("user."+field+"_too_long", "%s must be at most %d characters", field, max)
	}
	return nil
}

// checkURL accepts an empty value, our own uploads or an absolute http(s)
// URL. Other schemes (javascript:, data:) would be stored XSS wherever the
// value is rendered in href or src.
func checkURL(field, s string) error {
	if s == "" || strings.HasPrefix(s, "/v1/uploads/") || strings.HasPrefix(s, "/api/uploads/") {
		return nil
	}
	if u, err := url.Parse(s); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
		return nil
	}
	return errs.Invalid("user."+field+"_invalid", "%s must be an http(s) URL or an upload", field)
}
