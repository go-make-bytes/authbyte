package keys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/go-quicktest/qt"
)

func genPEM(t *testing.T) string {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	qt.Assert(t, qt.IsNil(err))

	der, err := x509.MarshalECPrivateKey(key)
	qt.Assert(t, qt.IsNil(err))

	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

// TestMaybeRotate proves F-8: rotation is a real, idempotent operation —
// re-loading the SAME key is a no-op (so a polling reloader doesn't churn), and
// loading a DIFFERENT key rotates while retaining the old key in the JWKS for
// overlapping validation.
func TestMaybeRotate(t *testing.T) {
	pem1 := genPEM(t)
	pem2 := genPEM(t)

	m, err := New(pem1)
	qt.Assert(t, qt.IsNil(err))
	first := m.ActiveKID()

	// Same key → no rotation.
	rotated, err := m.MaybeRotate(pem1)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsFalse(rotated))
	qt.Check(t, qt.Equals(m.ActiveKID(), first))

	// Different key → rotates; new active kid differs.
	rotated, err = m.MaybeRotate(pem2)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsTrue(rotated))
	qt.Check(t, qt.Not(qt.Equals(m.ActiveKID(), first)))

	// JWKS retains both keys (old kid still validates until tokens expire).
	doc, err := m.JWKS()
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.StringContains(string(doc), first))
	qt.Check(t, qt.StringContains(string(doc), m.ActiveKID()))
}

// A retired key leaves the published set, the lookup and memory once the time it
// is retained has passed, counted from the rotation that retired it.
func TestARetiredKeyIsDroppedAfterItsTime(t *testing.T) {
	m, err := New(genPEM(t))
	qt.Assert(t, qt.IsNil(err))
	at := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return at }
	m.Retain(time.Hour)
	first := m.ActiveKID()

	next := genPEM(t)
	_, err = m.MaybeRotate(next)
	qt.Assert(t, qt.IsNil(err))

	published := func() bool {
		doc, err := m.JWKS()
		qt.Assert(t, qt.IsNil(err))
		_, found := m.PublicKeyByKID(first)
		qt.Check(t, qt.Equals(strings.Contains(string(doc), first), found))

		return found
	}

	at = at.Add(time.Hour)
	qt.Check(t, qt.IsTrue(published()), qt.Commentf("to the end of its time"))

	at = at.Add(time.Second)
	qt.Check(t, qt.IsFalse(published()), qt.Commentf("past its time"))

	// The reload of an unchanged key, which a polling reloader repeats, lets go
	// of it.
	rotated, err := m.MaybeRotate(next)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsFalse(rotated))
	qt.Check(t, qt.HasLen(m.retired, 0))
}
