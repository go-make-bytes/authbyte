package routes

import (
	"context"
	"net/url"
	"testing"

	"github.com/go-make-bytes/authbyte/session"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// Recording an app's new session under the shared session takes several steps of
// the store. A fault at any of them leaves no session of the app that a sign-out
// does not reach, and a fault is answered as one, not as a refusal.

// signOutBrowser is the browser's sign-out through client, and whether it was
// answered with a redirect.
func signOutBrowser(t *testing.T, tc *azugo.TestClient, client string) bool {
	t.Helper()

	out := got(t)(tc.Get("/logout?client_id=" + client + "&redirect_uri=" + url.QueryEscape("https://plain.example/")))

	return out.location != ""
}

// signedOutWholly requires that the app sessions named are gone from the store,
// and that none of the grants renews.
func signedOutWholly(t *testing.T, store *faultStore, what string, sids []string, grants []appIn) {
	t.Helper()

	for _, sid := range sids {
		_, err := store.Memory.LoadSession(context.Background(), sid)
		qt.Check(t, qt.ErrorIs(err, session.ErrNotFound), qt.Commentf("%s: a session is still live", what))
	}
	for _, g := range grants {
		qt.Check(t, qt.Equals(g.renews(), fasthttp.StatusUnauthorized), qt.Commentf("%s: a grant still renews", what))
	}
}

func TestAStoreFaultAtTheRedeemLeavesNothingASignOutMisses(t *testing.T) {
	for name, c := range map[string]struct {
		op string
		f  fault
		// status is the redeem's answer; earlier says whether the app's earlier
		// session goes on after it.
		status  int
		earlier bool
	}{
		"the shared session cannot be read":     {"LoadShared", fault{nth: 1}, fasthttp.StatusServiceUnavailable, true},
		"the record is not written":             {"PutSharedApp", fault{nth: 1}, fasthttp.StatusServiceUnavailable, true},
		"the record's reply is lost":            {"PutSharedApp", fault{nth: 1, lost: true}, fasthttp.StatusServiceUnavailable, true},
		"the last check cannot read":            {"LoadShared", fault{nth: 2}, fasthttp.StatusServiceUnavailable, true},
		"the earlier session cannot be deleted": {"DeleteSession", fault{}, fasthttp.StatusOK, false},
		"its delete's reply is lost":            {"DeleteSession", fault{lost: true}, fasthttp.StatusOK, false},
		"its refresh grant cannot be deleted":   {"DeleteRefresh", fault{}, fasthttp.StatusOK, false},
		"the earlier session cannot be read":    {"LoadSession", fault{nth: 2}, fasthttp.StatusOK, false},
	} {
		for issuer, issue := range issuers {
			what := name + ", " + issuer
			var store *faultStore
			app, mem, _ := sharedApp(t, memberOfOne(), withFaults(&store))
			tc := app.TestClient()
			earlier := cardSignedIn(t, app, mem, tc, "plain-card", plainReturn, annasCard)

			code, verifier := issue(t, tc, "")
			newSID, _ := sessionOf(t, mem, code)

			store.fail(c.op, c.f)
			e := newEdge(t, app)
			status, body := e.exchange(signIn{code: code, verifier: verifier}, "plain-card", plainReturn)
			store.heal()

			grants := []appIn{earlier}
			qt.Check(t, qt.Equals(status, c.status), qt.Commentf("%s: %s", what, body["_raw"]))
			if status == fasthttp.StatusOK {
				refresh, _ := body["refresh_token"].(string)
				grants = append(grants, appIn{client: "plain-card", edge: e, refresh: refresh, sid: newSID})
			} else {
				unavailable(t, status, body["_raw"].(string), what)
				_, err := mem.LoadSession(context.Background(), newSID)
				qt.Check(t, qt.ErrorIs(err, session.ErrNotFound), qt.Commentf("%s: the new session is gone", what))
			}
			want := fasthttp.StatusUnauthorized
			if c.earlier {
				want = fasthttp.StatusOK
			}
			qt.Check(t, qt.Equals(earlier.renews(), want), qt.Commentf("%s: the earlier session", what))

			qt.Check(t, qt.IsTrue(signOutBrowser(t, tc, "plain-card")), qt.Commentf("%s", what))
			signedOutWholly(t, store, what, []string{earlier.sid, newSID}, grants)
		}
	}
}
