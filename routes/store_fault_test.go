package routes

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"sync"
	"testing"
	"time"

	authbytecore "github.com/go-make-bytes/authbyte"
	"github.com/go-make-bytes/authbyte/session"
	"github.com/go-make-bytes/authbyte/session/sessiontest"

	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// A session store that cannot answer at the exchange of a sign-in code is an
// outage, not a wrong code: the client is told to try again later.

var errStoreAway = errors.New("dial tcp: connection refused")

// fault is how one call of the store fails: before it runs, or, with lost, after
// it has run, its reply never arriving. nth is which call since the fault was
// set, from 1; 0 is every one.
type fault struct {
	nth  int
	lost bool
}

// faultStore is the in-memory session store with calls that can be made to fail.
type faultStore struct {
	*sessiontest.Memory

	mu     sync.Mutex
	faults map[string]fault
	calls  map[string]int
}

func newFaultStore(mem *sessiontest.Memory) *faultStore {
	return &faultStore{Memory: mem, faults: map[string]fault{}, calls: map[string]int{}}
}

func (s *faultStore) fail(op string, f fault) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.faults[op], s.calls[op] = f, 0
}

func (s *faultStore) heal() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.faults)
}

// run runs call as the store's operation op, failing it as set.
func (s *faultStore) run(op string, call func() error) error {
	s.mu.Lock()
	s.calls[op]++
	f, set := s.faults[op]
	hit := set && (f.nth == 0 || f.nth == s.calls[op])
	s.mu.Unlock()

	if !hit {
		return call()
	}
	if f.lost {
		_ = call()
	}

	return errStoreAway
}

func (s *faultStore) ConsumeAppCode(ctx context.Context, code string) (*session.AppCode, error) {
	var out *session.AppCode
	err := s.run("ConsumeAppCode", func() (e error) { out, e = s.Memory.ConsumeAppCode(ctx, code); return })
	if err != nil {
		return nil, err
	}

	return out, nil
}

func (s *faultStore) LoadSession(ctx context.Context, sid string) (*session.Session, error) {
	var out *session.Session
	err := s.run("LoadSession", func() (e error) { out, e = s.Memory.LoadSession(ctx, sid); return })
	if err != nil {
		return nil, err
	}

	return out, nil
}

func (s *faultStore) SaveRefresh(ctx context.Context, key string, g *session.RefreshGrant, expiresAt time.Time) error {
	return s.run("SaveRefresh", func() error { return s.Memory.SaveRefresh(ctx, key, g, expiresAt) })
}

func (s *faultStore) DeleteSession(ctx context.Context, sid string) error {
	return s.run("DeleteSession", func() error { return s.Memory.DeleteSession(ctx, sid) })
}

func (s *faultStore) DeleteRefresh(ctx context.Context, key string) error {
	return s.run("DeleteRefresh", func() error { return s.Memory.DeleteRefresh(ctx, key) })
}

func (s *faultStore) LoadShared(ctx context.Context, id string) (*session.Shared, error) {
	var out *session.Shared
	err := s.run("LoadShared", func() (e error) { out, e = s.Memory.LoadShared(ctx, id); return })
	if err != nil {
		return nil, err
	}

	return out, nil
}

func (s *faultStore) PutSharedApp(ctx context.Context, id, client, sid string, until time.Time) (string, error) {
	var out string
	err := s.run("PutSharedApp", func() (e error) { out, e = s.Memory.PutSharedApp(ctx, id, client, sid, until); return })
	if err != nil {
		return "", err
	}

	return out, nil
}

func (s *faultStore) EndShared(ctx context.Context, id string) (map[string]string, error) {
	var out map[string]string
	err := s.run("EndShared", func() (e error) { out, e = s.Memory.EndShared(ctx, id); return })
	if err != nil {
		return nil, err
	}

	return out, nil
}

// withFaults puts a faultStore over the test app's store and hands it to f.
func withFaults(f **faultStore) func(*authbytecore.App) {
	return func(a *authbytecore.App) {
		*f = newFaultStore(a.Session().(*sessiontest.Memory))
		a.SetSessionStore(*f)
	}
}

// unavailable requires the answer of a store that could not be read: 503, its
// code, and no token.
func unavailable(t *testing.T, status int, raw string, what string) {
	t.Helper()

	qt.Check(t, qt.Equals(status, fasthttp.StatusServiceUnavailable), qt.Commentf("%s: %s", what, raw))
	qt.Check(t, qt.StringContains(raw, "err:upstream:unavailable"), qt.Commentf("%s", what))
	qt.Check(t, qt.Not(qt.StringContains(raw, "_token")), qt.Commentf("%s", what))
}

// sansTrace is an answer without the parts that differ between two requests.
func sansTrace(body map[string]any) string {
	out := map[string]any{}
	for k, v := range body {
		if k != "_raw" && k != "trace_id" {
			out[k] = v
		}
	}
	b, _ := json.Marshal(out)

	return string(b)
}

// The code is taken in the store's first step. Away before it ran, the code is
// still good; with the reply lost, the code is spent and a second try is refused
// as any spent code is.
func TestACodeExchangeThatCannotTakeTheCodeIsUnavailable(t *testing.T) {
	for name, c := range map[string]struct {
		lost  bool
		again int
	}{
		"the store is away":  {false, fasthttp.StatusOK},
		"the reply was lost": {true, fasthttp.StatusUnauthorized},
	} {
		var store *faultStore
		app, mem := signInApp(t, withFaults(&store))
		e := newEdge(t, app)
		in := seedSignIn(t, mem, "product-spa", productRedirect)

		store.fail("ConsumeAppCode", fault{lost: c.lost})
		status, body := e.exchange(in, "product-spa", productRedirect)
		unavailable(t, status, body["_raw"].(string), name)
		qt.Check(t, qt.HasLen(mem.Keys("refresh:"), 0), qt.Commentf("%s", name))

		// The answer is the same for a code that never was.
		unknown, never := e.exchange(signIn{code: "never", verifier: in.verifier}, "product-spa", productRedirect)
		qt.Check(t, qt.Equals(unknown, status), qt.Commentf("%s", name))
		qt.Check(t, qt.Equals(sansTrace(never), sansTrace(body)), qt.Commentf("%s", name))

		store.heal()
		status, body = e.exchange(in, "product-spa", productRedirect)
		qt.Check(t, qt.Equals(status, c.again), qt.Commentf("%s, again: %s", name, body["_raw"]))
	}
}

// Away at a later step, the code is spent already: the answer is 503, the
// session made for the code is ended, and no refresh grant is left.
func TestACodeExchangeThatCannotGoOnIsUnavailable(t *testing.T) {
	for _, op := range []string{"LoadSession", "SaveRefresh"} {
		var store *faultStore
		app, mem := signInApp(t, withFaults(&store))
		e := newEdge(t, app)
		in := seedSignIn(t, mem, "product-spa", productRedirect)

		store.fail(op, fault{nth: 1})
		status, body := e.exchange(in, "product-spa", productRedirect)
		unavailable(t, status, body["_raw"].(string), op)
		qt.Check(t, qt.HasLen(mem.Keys("refresh:"), 0), qt.Commentf("%s", op))
		qt.Check(t, qt.HasLen(mem.Keys("sess:"), 0), qt.Commentf("%s", op))

		store.heal()
		status, body = e.exchange(in, "product-spa", productRedirect)
		qt.Check(t, qt.Equals(status, fasthttp.StatusUnauthorized), qt.Commentf("%s: the code is spent: %s", op, body["_raw"]))
	}
}

// A code that never was, or a session that has ended, is still refused as before.
func TestACodeExchangeOfWhatIsGoneIsStillUnauthorized(t *testing.T) {
	app, mem := signInApp(t)
	e := newEdge(t, app)

	status, body := e.exchange(signIn{code: "never", verifier: "v"}, "product-spa", productRedirect)
	qt.Check(t, qt.Equals(status, fasthttp.StatusUnauthorized), qt.Commentf("%s", body["_raw"]))

	in := seedSignIn(t, mem, "product-spa", productRedirect)
	qt.Assert(t, qt.IsNil(mem.DeleteSession(context.Background(), in.sid)))
	status, body = e.exchange(in, "product-spa", productRedirect)
	qt.Check(t, qt.Equals(status, fasthttp.StatusUnauthorized), qt.Commentf("%s", body["_raw"]))
	qt.Check(t, qt.HasLen(mem.Keys("refresh:"), 0))
}

// An AI app's code exchange answers a store fault the same way.
func TestAnAssistantsCodeExchangeWithTheStoreAwayIsUnavailable(t *testing.T) {
	for _, op := range []string{"ConsumeAppCode", "LoadSession"} {
		d := aiApp(t)
		store := newFaultStore(d.mem)
		d.core.SetSessionStore(store)

		tc := d.app.TestClient()
		verifier := randomToken(32)
		page := d.signInAs(t, tc, annasOID, aiAsk(verifier, url.Values{}))
		code := codeFrom(t, pick(t, tc, page, assistantWay(annasFirst)))

		store.fail(op, fault{nth: 1})
		status, out := tokenAt(t, d, "/token", codeExchange(code, verifier))
		unavailable(t, status, out["_status_text"].(string), op)
		qt.Check(t, qt.HasLen(d.mem.Keys("refresh:"), 0), qt.Commentf("%s", op))
		qt.Check(t, qt.HasLen(d.mem.Keys("conn:"), 0), qt.Commentf("%s", op))
	}
}
