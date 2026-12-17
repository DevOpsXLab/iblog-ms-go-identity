// Package jwtx issues and verifies EdDSA access tokens. identity signs; every
// other service (and the gateway) verifies with the public key from JWKS.
package jwtx

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/iBlog/iblog-ms-go-identity/internal/domain/access"
	"github.com/golang-jwt/jwt/v5"
)

const Issuer = "iblog-identity"

// Claims are what services trust about the caller.
type Claims struct {
	UserID int64    `json:"-"`
	Roles  []string `json:"roles,omitempty"`
	// EmailVerified is set once the user confirmed their email address.
	EmailVerified bool `json:"ev,omitempty"`
	// Perms are the permission codes ("resource.action") the user's roles
	// grant; "*" stands for a wildcard role (all of them).
	Perms []string `json:"perms,omitempty"`
	// SessionID is the refresh session the token was issued for.
	SessionID string `json:"sid,omitempty"`
	jwt.RegisteredClaims
}

// Can reports whether the token grants permission code.
func (c Claims) Can(code string) bool {
	for _, p := range c.Perms {
		if p == "*" || p == code {
			return true
		}
	}
	return false
}

func (c Claims) HasRole(r string) bool {
	for _, x := range c.Roles {
		if x == r {
			return true
		}
	}
	return false
}

// Signer issues access tokens.
type Signer struct {
	key ed25519.PrivateKey
	kid string
	ttl time.Duration
}

// ParsePrivateKey reads a PKCS#8 PEM Ed25519 key.
func ParsePrivateKey(pemBytes []byte) (ed25519.PrivateKey, error) {
	b, _ := pem.Decode(pemBytes)
	if b == nil {
		return nil, errors.New("jwtx: no PEM block")
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("jwtx: key is not Ed25519")
	}
	return ek, nil
}

func NewSigner(key ed25519.PrivateKey, ttl time.Duration) *Signer {
	return &Signer{key: key, kid: KeyID(key.Public().(ed25519.PublicKey)), ttl: ttl}
}

// KeyID is a stable id for a public key (first 16 bytes of its SHA-256).
func KeyID(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(s[:16])
}

// Issue returns a signed token and its expiry.
func (s *Signer) Issue(userID int64, g access.Grant, now time.Time) (string, time.Time, error) {
	exp := now.Add(s.ttl)
	c := Claims{
		Roles:         g.Roles,
		Perms:         g.Perms,
		SessionID:     g.SessionID,
		EmailVerified: g.Verified,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    Issuer,
			Subject:   strconv.FormatInt(userID, 10),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
		},
	}
	t := jwt.NewWithClaims(jwt.SigningMethodEdDSA, c)
	t.Header["kid"] = s.kid
	signed, err := t.SignedString(s.key)
	return signed, exp, err
}

// PublicKey is the key verifiers need.
func (s *Signer) PublicKey() ed25519.PublicKey { return s.key.Public().(ed25519.PublicKey) }

// JWKS is the public key set identity serves at /.well-known/jwks.json.
func (s *Signer) JWKS() []byte {
	pub := s.key.Public().(ed25519.PublicKey)
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
		"kid": s.kid, "x": base64.RawURLEncoding.EncodeToString(pub),
	}}})
	return b
}

// Verifier checks tokens against keys fetched from a JWKS URL (or set directly).
type Verifier struct {
	mu      sync.RWMutex
	keys    map[string]ed25519.PublicKey
	url     string
	fetched time.Time
	client  *http.Client

	refreshing sync.Mutex
	tried      time.Time
}

// refreshGap is the least time between two JWKS fetches.
const refreshGap = 30 * time.Second

// NewStaticVerifier trusts the given keys only (tests, identity itself).
func NewStaticVerifier(pubs ...ed25519.PublicKey) *Verifier {
	v := &Verifier{keys: map[string]ed25519.PublicKey{}}
	for _, p := range pubs {
		v.keys[KeyID(p)] = p
	}
	return v
}

var ErrInvalid = errors.New("jwtx: invalid token")

// Verify parses and validates a token, returning its claims.
func (v *Verifier) Verify(ctx context.Context, token string) (*Claims, error) {
	c := &Claims{}
	_, err := jwt.ParseWithClaims(token, c, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		return v.key(ctx, kid)
	},
		jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
		jwt.WithIssuer(Issuer),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(30*time.Second),
	)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	id, err := strconv.ParseInt(c.Subject, 10, 64)
	if err != nil || id <= 0 {
		return nil, ErrInvalid
	}
	c.UserID = id
	return c, nil
}

func (v *Verifier) key(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	v.mu.RLock()
	k, ok := v.keys[kid]
	stale := v.url != "" && time.Since(v.fetched) > 5*time.Minute
	empty := v.fetched.IsZero()
	v.mu.RUnlock()
	if ok && !stale || v.url == "" {
		if ok {
			return k, nil
		}
		return nil, errors.New("unknown kid")
	}
	// One refresh at a time and at most one per refreshGap, so tokens with
	// forged kids cannot turn every request into a JWKS fetch. While a refresh
	// runs, other requests keep using the keys already held; only the very
	// first fetch is waited for.
	locked := v.refreshing.TryLock()
	if !locked && empty {
		v.refreshing.Lock()
		locked = true
	}
	if locked {
		v.mu.RLock()
		due := v.fetched.IsZero() || time.Since(v.tried) > refreshGap
		v.mu.RUnlock()
		if due {
			v.mu.Lock()
			v.tried = time.Now()
			v.mu.Unlock()
			if err := v.refresh(ctx); err != nil && !ok {
				v.refreshing.Unlock()
				return nil, err
			}
		}
		v.refreshing.Unlock()
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if k, ok := v.keys[kid]; ok {
		return k, nil
	}
	return nil, errors.New("unknown kid")
}

func (v *Verifier) refresh(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.url, nil)
	if err != nil {
		return err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks: status %d", resp.StatusCode)
	}
	var set struct {
		Keys []struct{ Kid, Crv, X string } `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return err
	}
	keys := map[string]ed25519.PublicKey{}
	for _, k := range set.Keys {
		if k.Crv != "Ed25519" {
			continue
		}
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			continue
		}
		keys[k.Kid] = ed25519.PublicKey(x)
	}
	v.mu.Lock()
	v.keys, v.fetched = keys, time.Now()
	v.mu.Unlock()
	return nil
}
