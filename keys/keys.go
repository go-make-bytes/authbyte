// Package keys is the Identity/Auth key manager. It holds the token-signing
// private key (loaded from Vault/KMS via the secret store, or generated
// ephemerally in development), signs issued tokens, and publishes the matching
// public keys as a JWKS document. Overlapping rotation is supported by serving
// multiple kids until tokens under the old kid expire.
package keys

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/gmb-lib/go-authbyte/dpop"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

// Manager signs tokens and publishes the JWKS.
type Manager struct {
	method    jwt.SigningMethod
	ephemeral bool
	// now is the clock a retired key is aged by; a test sets it.
	now func() time.Time

	mu      sync.RWMutex
	active  *signingKey   // current signing key
	retired []*signingKey // previous keys, trusted until retain has passed
	// retain is how long a retired key stays trusted; 0 keeps it for the life
	// of the process.
	retain time.Duration
}

type signingKey struct {
	kid string
	key *ecdsa.PrivateKey
	// retiredAt is when another key took over signing; zero while active.
	retiredAt time.Time
}

// New creates a key manager from a PEM-encoded EC private key. If pemKey is
// empty an ephemeral key is generated (development only — tokens will not
// validate across restarts or pods).
func New(pemKey string) (*Manager, error) {
	var (
		key *ecdsa.PrivateKey
		err error
	)

	ephemeral := pemKey == ""
	if ephemeral {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	} else {
		key, err = jwt.ParseECPrivateKeyFromPEM([]byte(pemKey))
	}
	if err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}

	kid, err := dpop.Thumbprint(&key.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("keys: thumbprint: %w", err)
	}

	return &Manager{
		method:    jwt.SigningMethodES256,
		ephemeral: ephemeral,
		now:       time.Now,
		active:    &signingKey{kid: kid, key: key},
	}, nil
}

// Retain sets how long a retired key stays published and held after another takes
// over signing: no less than the longest life of a token signed with it.
func (m *Manager) Retain(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.retain = d
}

// Generated reports whether the active key was generated ephemerally (no PEM
// was supplied).
func (m *Manager) Generated() bool {
	return m.ephemeral
}

// Alg returns the JWS algorithm identifier (e.g. "ES256").
func (m *Manager) Alg() string {
	return m.method.Alg()
}

// Sign signs the claims with the active key, stamping its kid into the header.
func (m *Manager) Sign(claims jwt.Claims) (string, error) {
	return m.SignTyped(claims, "")
}

// SignTyped signs as Sign does and sets the header's typ, when given, so a reader
// can tell one kind of token from another signed with the same key (an access
// token from an ID token, [RFC 9068 §2.1]).
func (m *Manager) SignTyped(claims jwt.Claims, typ string) (string, error) {
	m.mu.RLock()
	active := m.active
	m.mu.RUnlock()

	tok := jwt.NewWithClaims(m.method, claims)
	tok.Header["kid"] = active.kid
	if typ != "" {
		tok.Header["typ"] = typ
	}

	return tok.SignedString(active.key)
}

// JWKS renders the public JWKS document (active key plus any retired keys still
// within the time they are retained).
func (m *Manager) JWKS() ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	keys := make([]jose.JSONWebKey, 0, 1+len(m.retired))
	keys = append(keys, m.publicJWK(m.active))
	for _, k := range m.retired {
		if !m.expired(k) {
			keys = append(keys, m.publicJWK(k))
		}
	}

	return json.Marshal(jose.JSONWebKeySet{Keys: keys})
}

// expired reports whether a retired key is past the time it is retained. The
// caller holds the lock.
func (m *Manager) expired(k *signingKey) bool {
	return m.retain > 0 && m.now().Sub(k.retiredAt) > m.retain
}

func (m *Manager) publicJWK(k *signingKey) jose.JSONWebKey {
	return jose.JSONWebKey{
		Key:       k.key.Public(),
		KeyID:     k.kid,
		Algorithm: m.method.Alg(),
		Use:       "sig",
	}
}

// Rotate installs a new active signing key and retains the previous one in the
// JWKS so tokens signed under it keep validating until they expire.
func (m *Manager) Rotate(pemKey string) error {
	_, err := m.MaybeRotate(pemKey)

	return err
}

// MaybeRotate installs pemKey as the active signing key only if it differs from
// the current one (by JWK thumbprint / kid), retaining the previous key in the
// JWKS for overlapping rotation. It reports whether a rotation occurred, so a
// reloader can poll the key secret and rotate without redeploy while ignoring
// unchanged reloads. Every call also lets go of the retired keys whose time has
// passed.
func (m *Manager) MaybeRotate(pemKey string) (bool, error) {
	m.mu.Lock()
	// DeleteFunc clears the slots it frees, so nothing keeps a dropped key.
	m.retired = slices.DeleteFunc(m.retired, m.expired)
	m.mu.Unlock()

	if pemKey == "" {
		return false, nil
	}

	key, err := jwt.ParseECPrivateKeyFromPEM([]byte(pemKey))
	if err != nil {
		return false, fmt.Errorf("keys: rotate: %w", err)
	}

	kid, err := dpop.Thumbprint(&key.PublicKey)
	if err != nil {
		return false, fmt.Errorf("keys: rotate thumbprint: %w", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.active != nil && m.active.kid == kid {
		return false, nil // unchanged — nothing to do
	}

	if m.active != nil {
		m.active.retiredAt = m.now()
		m.retired = append(m.retired, m.active)
	}
	m.active = &signingKey{kid: kid, key: key}
	m.ephemeral = false

	return true, nil
}

// PublicKey returns the active public key (used for local self-validation).
func (m *Manager) PublicKey() crypto.PublicKey {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return m.active.key.Public()
}

// PublicKeyByKID returns the public key for a given key id, matching the active
// key or any retired key still within the time it is retained. It lets the service
// verify a token it issued (e.g. a token-exchange subject token), including one
// signed just before a key rotation. The second return is false for an unknown
// kid.
func (m *Manager) PublicKeyByKID(kid string) (crypto.PublicKey, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.active != nil && m.active.kid == kid {
		return m.active.key.Public(), true
	}
	for _, k := range m.retired {
		if k.kid == kid && !m.expired(k) {
			return k.key.Public(), true
		}
	}

	return nil, false
}

// ActiveKID returns the kid of the active signing key.
func (m *Manager) ActiveKID() string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return m.active.kid
}
