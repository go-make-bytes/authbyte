package session_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/go-make-bytes/authbyte/session"
	"github.com/go-make-bytes/authbyte/session/sessiontest"

	"github.com/go-quicktest/qt"
)

// sharedStore is the shared-session half of the service's session store.
type sharedStore interface {
	CreateShared(ctx context.Context, id string, sh *session.Shared) error
	ReplaceShared(ctx context.Context, id string, sh *session.Shared) error
	LoadShared(ctx context.Context, id string) (*session.Shared, error)
	PutSharedApp(ctx context.Context, id, client, sid string, until time.Time) (string, error)
	SharedAppEnded(ctx context.Context, id, sid string) error
	SharedApps(ctx context.Context, id string) (map[string]string, error)
	EndShared(ctx context.Context, id string) (map[string]string, error)
}

// bothSharedStores runs check over the in-memory store and, with
// VALKEY_TEST_URL set, the service's store on a real Valkey.
func bothSharedStores(t *testing.T, check func(t *testing.T, s sharedStore)) {
	t.Helper()

	t.Run("memory", func(t *testing.T) { check(t, sessiontest.NewMemory()) })
	t.Run("valkey", func(t *testing.T) { check(t, valkeyStore(t)) })
}

func aShared(subject string) *session.Shared {
	sh := &session.Shared{SecretHash: "hash", Subject: subject}
	now := time.Now()
	sh.Keep(session.Way{Method: "webEid", SignedIn: now, Ends: now.Add(time.Hour)})

	return sh
}

// A shared session is made once, read back, replaced only while it lives, and
// ended with its list of app sessions.
func TestASharedSessionLivesAndEnds(t *testing.T) {
	bothSharedStores(t, func(t *testing.T, s sharedStore) {
		ctx := context.Background()
		sh := aShared("sub-anna")

		qt.Assert(t, qt.IsNil(s.CreateShared(ctx, "one", sh)))
		qt.Check(t, qt.IsNotNil(s.CreateShared(ctx, "one", aShared("sub-janis"))))
		got, err := s.LoadShared(ctx, "one")
		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.Equals(got.Subject, "sub-anna"))

		got.SecretHash = "another"
		qt.Check(t, qt.IsNil(s.ReplaceShared(ctx, "one", got)))
		again, _ := s.LoadShared(ctx, "one")
		qt.Check(t, qt.Equals(again.SecretHash, "another"))

		_, err = s.PutSharedApp(ctx, "one", "app", "sid-1", sh.ExpiresAt)
		qt.Check(t, qt.IsNil(err))
		apps, err := s.EndShared(ctx, "one")
		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.DeepEquals(apps, map[string]string{"app": "sid-1"}))
		_, err = s.LoadShared(ctx, "one")
		qt.Check(t, qt.ErrorIs(err, session.ErrNotFound))
		apps, err = s.SharedApps(ctx, "one")
		qt.Check(t, qt.IsNil(err))
		qt.Check(t, qt.HasLen(apps, 0))
		qt.Check(t, qt.ErrorIs(s.ReplaceShared(ctx, "one", got), session.ErrNotFound))
	})
}

// C7 cases 12, 13: a shared session is ended once. Of two ends at once, one takes
// its list of app sessions and the other is answered that it had ended. An app
// recorded after the end makes a list of its own, which no end will take: the
// reason an answer reads the shared session again after recording its app.
func TestASharedSessionEndsOnce(t *testing.T) {
	bothSharedStores(t, func(t *testing.T, s sharedStore) {
		ctx := context.Background()
		sh := aShared("sub-anna")
		qt.Assert(t, qt.IsNil(s.CreateShared(ctx, "one", sh)))
		for _, app := range []string{"a", "b", "c"} {
			_, err := s.PutSharedApp(ctx, "one", app, "sid-"+app, sh.ExpiresAt)
			qt.Assert(t, qt.IsNil(err))
		}

		var mu sync.Mutex
		var taken []map[string]string
		gone := 0
		var wg sync.WaitGroup
		for range 2 {
			wg.Go(func() {
				apps, err := s.EndShared(ctx, "one")
				mu.Lock()
				defer mu.Unlock()
				if errors.Is(err, session.ErrNotFound) {
					gone++

					return
				}
				qt.Check(t, qt.IsNil(err))
				taken = append(taken, apps)
			})
		}
		wg.Wait()
		qt.Check(t, qt.Equals(gone, 1))
		qt.Assert(t, qt.HasLen(taken, 1))
		qt.Check(t, qt.DeepEquals(taken[0], map[string]string{"a": "sid-a", "b": "sid-b", "c": "sid-c"}))

		_, err := s.PutSharedApp(ctx, "one", "late", "sid-late", sh.ExpiresAt)
		qt.Check(t, qt.IsNil(err))
		_, err = s.LoadShared(ctx, "one")
		qt.Check(t, qt.ErrorIs(err, session.ErrNotFound))
		_, err = s.EndShared(ctx, "one")
		qt.Check(t, qt.ErrorIs(err, session.ErrNotFound))
	})
}

// Case 29, 36: app sessions recorded at once, by many clients, are all kept; one
// client recorded again answers the session it had, once.
func TestAppSessionsAreKeptPerClientAtOnce(t *testing.T) {
	bothSharedStores(t, func(t *testing.T, s sharedStore) {
		ctx := context.Background()
		sh := aShared("sub-anna")
		qt.Assert(t, qt.IsNil(s.CreateShared(ctx, "one", sh)))

		const n = 32
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() {
				_, err := s.PutSharedApp(ctx, "one", fmt.Sprintf("app-%d", i), fmt.Sprintf("sid-%d", i), sh.ExpiresAt)
				qt.Check(t, qt.IsNil(err))
			})
		}
		wg.Wait()
		apps, err := s.SharedApps(ctx, "one")
		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.HasLen(apps, n))

		var mu sync.Mutex
		var answered []string
		for i := range 2 {
			wg.Go(func() {
				prev, err := s.PutSharedApp(ctx, "one", "twice", fmt.Sprintf("tab-%d", i), sh.ExpiresAt)
				qt.Check(t, qt.IsNil(err))
				mu.Lock()
				answered = append(answered, prev)
				mu.Unlock()
			})
		}
		wg.Wait()
		apps, _ = s.SharedApps(ctx, "one")
		last := apps["twice"]
		qt.Check(t, qt.IsTrue(last == "tab-0" || last == "tab-1"))
		// One of the two was answered nothing; the other the first one's session.
		qt.Check(t, qt.ContentEquals(answered, []string{"", map[string]string{"tab-0": "tab-1", "tab-1": "tab-0"}[last]}))

		_, err = s.PutSharedApp(ctx, "one", "late", "sid", time.Now().Add(-time.Second))
		qt.Check(t, qt.IsTrue(errors.Is(err, session.ErrNotFound)))
	})
}

// A replaced app session stays in the list until it is said to have ended, so the
// end of the shared session answers it too.
func TestAReplacedAppSessionStaysListedUntilItHasEnded(t *testing.T) {
	bothSharedStores(t, func(t *testing.T, s sharedStore) {
		ctx := context.Background()
		sh := aShared("sub-anna")
		qt.Assert(t, qt.IsNil(s.CreateShared(ctx, "one", sh)))
		put := func(sid string) {
			_, err := s.PutSharedApp(ctx, "one", "app", sid, sh.ExpiresAt)
			qt.Assert(t, qt.IsNil(err))
		}
		listed := func() map[string]string {
			apps, err := s.SharedApps(ctx, "one")
			qt.Assert(t, qt.IsNil(err))

			return apps
		}

		put("first")
		put("first")
		qt.Check(t, qt.DeepEquals(listed(), map[string]string{"app": "first"}))
		put("second")
		put("third")
		qt.Check(t, qt.DeepEquals(listed(), map[string]string{
			"app": "third", session.EndingApp + "first": "first", session.EndingApp + "second": "second",
		}))
		qt.Assert(t, qt.IsNil(s.SharedAppEnded(ctx, "one", "first")))
		qt.Assert(t, qt.IsNil(s.SharedAppEnded(ctx, "one", "never")))
		// The current session of the app is not an ending one.
		qt.Assert(t, qt.IsNil(s.SharedAppEnded(ctx, "one", "third")))
		apps, err := s.EndShared(ctx, "one")
		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.DeepEquals(apps, map[string]string{"app": "third", session.EndingApp + "second": "second"}))
		qt.Check(t, qt.IsNil(s.SharedAppEnded(ctx, "one", "second")))
		qt.Check(t, qt.HasLen(listed(), 0))
	})
}
