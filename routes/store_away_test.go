package routes

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	authbytecore "github.com/go-make-bytes/authbyte"

	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

const signOutUnfinished = "The sign-out did not finish"

// A sign-out the store cannot carry out says so, keeps the cookie and sends
// nobody on, so that trying again ends everything.
func TestASignOutTheStoreCannotCarryOutDidNotFinish(t *testing.T) {
	for _, op := range []string{"LoadShared", "EndShared"} {
		var store *faultStore
		app, mem, _ := sharedApp(t, nil, withFaults(&store))
		b := newBrowser(t, app)
		first := b.signIn(mem, "plain-card", plainReturn, annasCard)
		id, cookie := b.id(), b.shared

		store.fail(op, fault{})
		a := b.logout()
		qt.Check(t, qt.Equals(a.status, fasthttp.StatusServiceUnavailable), qt.Commentf("%s: %s", op, a.body))
		qt.Check(t, qt.Equals(a.location, ""), qt.Commentf("%s", op))
		qt.Check(t, qt.StringContains(a.body, signOutUnfinished), qt.Commentf("%s", op))
		qt.Check(t, qt.Equals(a.header["Cache-Control"], "no-store"), qt.Commentf("%s", op))
		qt.Check(t, qt.Equals(b.shared, cookie), qt.Commentf("%s", op))

		lv := got(t)(b.tc.Get("/logout?client_id=plain-card&redirect_uri="+url.QueryEscape("https://plain.example/"),
			asBrowser(b.tc), b.sends(), b.tc.WithHeader("Accept-Language", "lv")))
		qt.Check(t, qt.StringContains(lv.body, "Izrakstīšanās netika pabeigta"), qt.Commentf("%s", op))
		// An empty address is this page again, with its query, which the page itself never writes out.
		qt.Check(t, qt.StringContains(lv.body, `<a class="btn pri" href="">Mēģināt vēlreiz</a>`), qt.Commentf("%s", op))
		qt.Check(t, qt.Not(qt.StringContains(lv.body, "plain.example")), qt.Commentf("%s", op))
		program := got(t)(b.tc.Get("/logout?client_id=plain-card&redirect_uri="+url.QueryEscape("https://plain.example/"), b.sends()))
		qt.Check(t, qt.Equals(program.status, fasthttp.StatusServiceUnavailable), qt.Commentf("%s", op))
		qt.Check(t, qt.StringContains(program.body, "err:upstream:unavailable"), qt.Commentf("%s", op))

		store.heal()
		a = b.logout()
		qt.Check(t, qt.Equals(a.location, "https://plain.example/"), qt.Commentf("%s", op))
		qt.Check(t, qt.Equals(b.shared, ""), qt.Commentf("%s", op))
		signedOut(t, mem, id, first)
	}
}

// An AI app is told it is disconnected only when it is: a session the store
// cannot read is 503, and one that is gone is revoked.
func TestAnAssistantsRevokeWithTheStoreAwayIsUnavailable(t *testing.T) {
	d := aiApp(t)
	tokens := d.connected(t)
	store := newFaultStore(d.mem)
	d.core.SetSessionStore(store)
	revoke := url.Values{"token": {tokens["refresh_token"].(string)}, "client_id": {aiClient}}

	store.fail("LoadSession", fault{})
	status, out := tokenAt(t, d, "/revoke", revoke)
	qt.Check(t, qt.Equals(status, fasthttp.StatusServiceUnavailable), qt.Commentf("%v", out))
	store.heal()
	qt.Check(t, qt.HasLen(d.mem.Keys("refresh:"), 1))

	status, out = tokenAt(t, d, "/revoke", revoke)
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK), qt.Commentf("%v", out))
	status, _ = tokenAt(t, d, "/token", appRefreshForm(tokens["refresh_token"].(string)))
	qt.Check(t, qt.Equals(status, fasthttp.StatusBadRequest))
}

type awayReplay struct{ away bool }

func (r *awayReplay) CheckAndSet(context.Context, string, time.Duration) (bool, error) {
	if r.away {
		return false, errors.New("dial tcp: connection refused")
	}

	return true, nil
}

// A proof that cannot be checked for reuse is refused as an outage, before
// anything is spent.
func TestAReplayStoreThatCannotAnswerIsUnavailable(t *testing.T) {
	replays := &awayReplay{}
	var core *authbytecore.App
	app, mem := signInApp(t, func(a *authbytecore.App) { a.SetReplay(replays); core = a })
	logs := observe(t, core)
	e := newEdge(t, app)
	in := seedSignIn(t, mem, "product-spa", productRedirect)
	e.exchange(signIn{code: "x", verifier: "y"}, "product-spa", productRedirect) // learns the nonce

	replays.away = true
	logs.TakeAll()
	status, body := e.exchange(in, "product-spa", productRedirect)
	qt.Check(t, qt.Equals(status, fasthttp.StatusServiceUnavailable), qt.Commentf("%s", body["_raw"]))
	qt.Check(t, qt.StringContains(body["_raw"].(string), "err:upstream:unavailable"))
	qt.Check(t, qt.Equals(refusedLine(t, logs, "exchange", in.code), "store authorization_code product-spa"))
	status, body = e.revoke("whatever", "product-spa")
	qt.Check(t, qt.Equals(status, fasthttp.StatusServiceUnavailable), qt.Commentf("%s", body["_raw"]))

	replays.away = false
	status, body = e.exchange(in, "product-spa", productRedirect)
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK), qt.Commentf("%s", body["_raw"]))
}

// A repeated parameter is named only when it is one the endpoint reads: any
// other name is the caller's own text, neither answered back nor logged.
func TestARepeatedNameOfTheCallersOwnIsNotRepeatedBack(t *testing.T) {
	var core *authbytecore.App
	app, _ := signInApp(t, func(a *authbytecore.App) { core = a })
	logs := observe(t, core)
	tc := app.TestClient()

	for _, name := range []string{"caller-text-name", strings.Repeat("Z", 200000)} {
		logs.TakeAll()
		resp, err := tc.Post("/token", []byte("grant_type=refresh_token&"+name+"=1&"+name+"=2"), tc.WithHost(testHost),
			tc.WithHeader("Content-Type", "application/x-www-form-urlencoded"))
		a := got(t)(resp, err)
		qt.Check(t, qt.Equals(a.status, fasthttp.StatusUnprocessableEntity))
		qt.Check(t, qt.IsTrue(len(a.body) < 600), qt.Commentf("%d bytes", len(a.body)))
		qt.Check(t, qt.StringContains(a.body, "parameter"))
		for _, e := range logs.TakeAll() {
			text := e.Message
			for _, v := range e.ContextMap() {
				if s, ok := v.(string); ok {
					text += " " + s
				}
			}
			qt.Check(t, qt.Not(qt.StringContains(text, name[:8])), qt.Commentf("%s", e.Message))
			qt.Check(t, qt.IsTrue(len(text) < 5000), qt.Commentf("%s: %d bytes", e.Message, len(text)))
		}
	}
}
