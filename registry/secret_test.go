package registry

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"testing"
)

// Every client a secret is checked for costs one comparison of two digests,
// whether the registry knows the client or not and whatever the lengths, so the
// time a refusal takes names neither a client nor the length of its secret.
func TestEverySecretCheckCostsOneDigestComparison(t *testing.T) {
	r := load(t)
	var compared int
	sameDigest = func(a, b []byte) int {
		if len(a) != sha256.Size || len(b) != sha256.Size {
			t.Errorf("compared %d bytes with %d, not two digests", len(a), len(b))
		}
		compared++

		return subtle.ConstantTimeCompare(a, b)
	}
	t.Cleanup(func() { sameDigest = subtle.ConstantTimeCompare })

	for _, c := range []struct {
		name, client, secret string
		want                 error
	}{
		{"right", "svc:signflow", "orch-secret", nil},
		{"wrong, same length", "svc:signflow", "orch-secreT", ErrBadSecret},
		{"wrong, shorter", "svc:signflow", "o", ErrBadSecret},
		{"empty", "svc:signflow", "", ErrBadSecret},
		{"unknown client", "svc:unknown", "orch-secret", ErrUnknownClient},
		{"disabled client", "svc:disabled", "orch-secret", ErrUnknownClient},
	} {
		compared = 0
		_, err := r.Authenticate(c.client, c.secret)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
		if compared != 1 {
			t.Errorf("%s: %d digest comparisons, want 1", c.name, compared)
		}
	}

	compared = 0
	if _, err := r.AuthenticateSignIn("nobody", "orch-secret", true); !errors.Is(err, ErrUnknownSignInClient) {
		t.Errorf("unknown sign-in client: got %v", err)
	}
	if compared != 1 {
		t.Errorf("unknown sign-in client: %d digest comparisons, want 1", compared)
	}
}
