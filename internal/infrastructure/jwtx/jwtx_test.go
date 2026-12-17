package jwtx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/iBlog/iblog-ms-go-identity/internal/domain/access"
)

func TestIssueVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	s := NewSigner(priv, 10*time.Minute)
	tok, _, err := s.Issue(42, access.Grant{Roles: []string{"admin"}, Perms: []string{"post.update"}, Verified: true}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewStaticVerifier(pub).Verify(context.Background(), tok)
	if err != nil {
		t.Fatal(err)
	}
	if c.UserID != 42 || !c.HasRole("admin") || !c.EmailVerified || !c.Can("post.update") || c.Can("post.delete") {
		t.Fatalf("claims = %+v", c)
	}
}

func TestVerifyRejects(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	s := NewSigner(priv, time.Minute)

	tok, _, _ := s.Issue(1, access.Grant{}, time.Now())
	if _, err := NewStaticVerifier(otherPub).Verify(context.Background(), tok); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong key: err = %v", err)
	}
	old, _, _ := s.Issue(1, access.Grant{}, time.Now().Add(-time.Hour))
	if _, err := NewStaticVerifier(priv.Public().(ed25519.PublicKey)).Verify(context.Background(), old); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expired: err = %v", err)
	}
}
