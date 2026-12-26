package routes

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-make-bytes/authbyte/rolebyte"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
	"go.uber.org/zap/zaptest/observer"
)

// Every refused renewal is one log line naming why in a fixed word, and nothing
// that names the person or the token; the answer is as before.

// refusals are the reasons of the lines logged since the last call.
func refusals(logs *observer.ObservedLogs) []string {
	var out []string
	for _, e := range logs.TakeAll() {
		if e.Message == renewalRefusedMessage {
			reason, _ := e.ContextMap()["reason"].(string)
			out = append(out, reason)
		}
	}

	return out
}

func TestARefusedAssistantRenewalIsLogged(t *testing.T) {
	d, logs := loggedApp(t)
	anna := personKeyOf(annasOID)

	check := func(name string, form url.Values, status int, code string, want string) {
		t.Helper()

		logs.TakeAll()
		s, out := tokenAt(t, d, "/token", form)
		qt.Check(t, qt.Equals(s, status), qt.Commentf("%s: %v", name, out))
		if code != "" {
			qt.Check(t, qt.Equals(out["error"], any(code)), qt.Commentf("%s", name))
		}
		all := logText(logs)
		qt.Check(t, qt.DeepEquals(refusals(logs), []string{want}), qt.Commentf("%s: %s", name, all))
		for _, secret := range []string{form.Get("refresh_token"), "sub-of-anna"} {
			if secret == "" {
				continue
			}
			for _, line := range strings.Split(all, "\n") {
				if strings.Contains(line, renewalRefusedMessage) {
					qt.Check(t, qt.Not(qt.StringContains(line, secret)), qt.Commentf("%s", name))
				}
			}
		}
	}

	check("no token", appRefreshForm(""), fasthttp.StatusBadRequest, "invalid_request", reasonRequest)
	check("unknown", appRefreshForm("nothing"), fasthttp.StatusBadRequest, "invalid_grant", reasonUnknownToken)

	out := d.connected(t)
	form := appRefreshForm(out["refresh_token"].(string))
	form.Set("resource", "https://other.example/mcp")
	check("another resource", form, fasthttp.StatusBadRequest, "invalid_target", reasonResource)

	logs.TakeAll()
	status, next := tokenAt(t, d, "/token", appRefreshForm(out["refresh_token"].(string)))
	qt.Assert(t, qt.Equals(status, fasthttp.StatusOK), qt.Commentf("%v", next))
	qt.Check(t, qt.HasLen(refusals(logs), 0), qt.Commentf("a renewal that succeeds logs no refusal"))
	check("used twice", appRefreshForm(out["refresh_token"].(string)), fasthttp.StatusBadRequest, "invalid_grant", reasonReused)

	out = d.connected(t)
	d.register.assistants[anna] = nil
	check("assistant gone", appRefreshForm(out["refresh_token"].(string)), fasthttp.StatusBadRequest, "invalid_grant", reasonAssistant)
	d.register.assistants[anna] = []rolebyte.Assistant{annasFirst, annasSecond}
	out = d.connected(t)
	d.register.assistantsErr = context.DeadlineExceeded
	check("register down", appRefreshForm(out["refresh_token"].(string)), fasthttp.StatusBadGateway, "", reasonRegister)
}

func TestARefusedAppRenewalIsLogged(t *testing.T) {
	d, logs := loggedApp(t)
	tc := d.app.TestClient()
	d.appSignIn(t, tc, "sso-app", ssoReturn, annasOID)
	app := answeredApp(t, d.app, d.mem, tc, "sso-app", ssoReturn)

	expect := func(name string, status int, got int, want string) {
		t.Helper()

		qt.Check(t, qt.Equals(got, status), qt.Commentf("%s", name))
		all := logText(logs)
		qt.Check(t, qt.DeepEquals(refusals(logs), []string{want}), qt.Commentf("%s: %s", name, all))
	}

	logs.TakeAll()
	status, _ := app.edge.refresh(app.refresh, app.client)
	qt.Assert(t, qt.Equals(status, fasthttp.StatusOK))
	qt.Check(t, qt.HasLen(refusals(logs), 0), qt.Commentf("the nonce challenge and a renewal are no refusal"))

	status, _ = app.edge.refresh("nothing", app.client)
	expect("unknown", fasthttp.StatusUnauthorized, status, reasonUnknownToken)
	status, _ = app.edge.refresh(app.refresh, "signer")
	expect("another client", fasthttp.StatusUnauthorized, status, reasonOtherClient)
	// An id the registry does not know is the caller's own text: not written.
	status, _ = app.edge.refresh(app.refresh, "no-such-client")
	qt.Check(t, qt.Equals(status, fasthttp.StatusUnauthorized))
	lines := logs.FilterMessage(renewalRefusedMessage).All()
	qt.Assert(t, qt.HasLen(lines, 1))
	qt.Check(t, qt.DeepEquals(lines[0].ContextMap()["reason"], any(reasonClient)))
	_, named := lines[0].ContextMap()["client"]
	qt.Check(t, qt.IsFalse(named), qt.Commentf("%v", lines[0].ContextMap()))
	qt.Check(t, qt.Not(qt.StringContains(fmt.Sprint(lines[0].ContextMap()), "no-such-client")))
	logs.TakeAll()
	other := newEdge(t, d.app)
	status, _ = other.refresh(app.refresh, app.client)
	expect("another key", fasthttp.StatusUnauthorized, status, reasonOtherKey)
	status, _ = app.edge.post("/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {app.client}})
	expect("no token", fasthttp.StatusBadRequest, status, reasonRequest)

	resp, err := tc.Post("/token", []byte("grant_type=refresh_token"), tc.WithHost(testHost),
		tc.WithHeader("Content-Type", "application/x-www-form-urlencoded"), tc.WithHeader(headerDPoP, "junk"))
	qt.Assert(t, qt.IsNil(err))
	expect("no proof", fasthttp.StatusUnauthorized, resp.StatusCode(), reasonProof)
	fasthttp.ReleaseResponse(resp)

	d.register.memberships = nil
	status, _ = app.edge.refresh(app.refresh, app.client)
	expect("no membership", fasthttp.StatusForbidden, status, reasonMembership)

	qt.Assert(t, qt.IsNil(d.mem.DeleteSession(context.Background(), app.sid)))
	status, _ = app.edge.refresh(app.refresh, app.client)
	expect("session ended", fasthttp.StatusUnauthorized, status, reasonSessionEnded)
}

// downReplay is the proof store while it cannot answer.
type downReplay struct{}

func (downReplay) CheckAndSet(context.Context, string, time.Duration) (bool, error) {
	return false, errors.New("the store is away")
}

// A renewal refused because the proof store is away is the store's refusal, not
// the proof's.
func TestARenewalWithTheProofStoreAwayIsLoggedAsTheStore(t *testing.T) {
	d, logs := loggedApp(t)
	tc := d.app.TestClient()
	d.appSignIn(t, tc, "sso-app", ssoReturn, annasOID)
	app := answeredApp(t, d.app, d.mem, tc, "sso-app", ssoReturn)

	d.core.SetReplay(downReplay{})
	logs.TakeAll()
	status, _ := app.edge.refresh(app.refresh, app.client)
	qt.Check(t, qt.Equals(status, fasthttp.StatusInternalServerError))
	qt.Check(t, qt.DeepEquals(refusals(logs), []string{reasonStore}))
}
