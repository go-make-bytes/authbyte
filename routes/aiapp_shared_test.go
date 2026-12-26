package routes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	authbytecore "github.com/go-make-bytes/authbyte"
	"github.com/go-make-bytes/authbyte/rolebyte"
	"github.com/go-make-bytes/authbyte/session"
	"github.com/go-make-bytes/authbyte/session/sessiontest"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// An AI app's sign-in and the browser's shared session: it is answered from one,
// it makes or joins one, and the person still chooses.

const (
	ssoReturn    = "https://sso.example/cb"
	signerReturn = "https://signer.example/cb"
)

var againRe = regexp.MustCompile(`<div class="who"><span>(.*?)</span><a href="([^"]+)">(.*?)</a></div>`)

// atTime moves the routes' clock and the store's to at.
func atTime(t *testing.T, mem *sessiontest.Memory, at time.Time) {
	t.Helper()

	now := func() time.Time { return at }
	clock = now
	mem.SetClock(now)
	t.Cleanup(func() { clock = time.Now })
}

// shownFrom is an answer read as a page with its form's address and token.
func shownFrom(a answer) shown {
	s := shown{answer: a}
	if m := actionRe.FindStringSubmatch(a.body); m != nil {
		s.action = html.UnescapeString(m[1])
	}
	if m := tokenRe.FindStringSubmatch(a.body); m != nil {
		s.token = m[1]
	}

	return s
}

// ask sends tc's browser to /authorize with q.
func (d *aiDeployment) ask(t *testing.T, tc *azugo.TestClient, q url.Values) answer {
	t.Helper()

	return got(t)(tc.Get("/authorize?"+q.Encode(), asBrowser(tc)))
}

// appAsk is a product client's authorization request.
func appAsk(client, back string) url.Values {
	q := pageQuery(client, back)
	q.Set("acr_values", "upstream")

	return q
}

// appSignIn signs oid in at the directory for a product client and answers where
// the browser was sent.
func (d *aiDeployment) appSignIn(t *testing.T, tc *azugo.TestClient, client, back, oid string) answer {
	t.Helper()

	a := d.ask(t, tc, appAsk(client, back))
	loc, err := url.Parse(a.location)
	qt.Assert(t, qt.IsNil(err))
	state := loc.Query().Get("state")

	var f session.Flow
	qt.Assert(t, qt.IsNil(json.Unmarshal([]byte(d.mem.Entries()["flow:"+state]), &f)), qt.Commentf("%s", a.location))
	d.lanes.entra.answer(directoryUserinfo(oid))
	d.lanes.entra.expect(f.Nonce, oid)

	return complete(t, tc, entraPath, state)
}

// sharedEnd is the end of tc's browser's shared session.
func (d *aiDeployment) sharedEnd(t *testing.T, tc *azugo.TestClient) time.Time {
	t.Helper()

	_, sh := sharedOf(t, d.mem, tc)

	return sh.ExpiresAt
}

// sessionsOf are the live sessions' records.
func sessionsOf(t *testing.T, mem *sessiontest.Memory) []session.Session {
	t.Helper()

	var out []session.Session
	for k, v := range mem.Entries() {
		if strings.HasPrefix(k, "sess:") {
			var s session.Session
			qt.Assert(t, qt.IsNil(json.Unmarshal([]byte(v), &s)))
			out = append(out, s)
		}
	}

	return out
}

func codesIn(d *aiDeployment) int { return len(d.mem.Keys("code:")) }

// pressRefused requires the press answered with the page of an ended attempt and
// no code for the app.
func pressRefused(t *testing.T, a answer) {
	t.Helper()

	qt.Check(t, qt.Equals(a.status, fasthttp.StatusUnauthorized), qt.Commentf("%d %s %s", a.status, a.location, a.body))
	qt.Check(t, qt.Not(qt.StringContains(a.location, "code=")))
}

// signedInApp is a browser with Anna signed in to the single sign-on app.
func signedInApp(t *testing.T) (*aiDeployment, *azugo.TestClient) {
	t.Helper()

	d := aiApp(t)
	t.Cleanup(func() { clock = time.Now })
	tc := d.app.TestClient()
	a := d.appSignIn(t, tc, "sso-app", ssoReturn, annasOID)
	qt.Assert(t, qt.Not(qt.Equals(codeAt(t, a, ssoReturn), "")), qt.Commentf("%d %s %s", a.status, a.location, a.body))

	return d, tc
}

// Point 1: with a live shared session an AI app's sign-in is answered with the
// assistant page, with no provider visit; nothing is connected until the press.
func TestAnAIAppIsAnsweredFromTheSharedSessionWithThePage(t *testing.T) {
	d, tc := signedInApp(t)
	before := codesIn(d)

	verifier := randomToken(32)
	a := d.ask(t, tc, aiAsk(verifier, url.Values{"acr_values": nil}))
	qt.Assert(t, qt.Equals(a.status, fasthttp.StatusOK), qt.Commentf("%s %s", a.location, a.body))
	qt.Check(t, qt.Equals(a.location, ""))
	qt.Check(t, qt.DeepEquals(ways(a.body), []string{assistantWay(annasFirst), assistantWay(annasSecond)}))
	qt.Check(t, qt.Equals(codesIn(d), before), qt.Commentf("no code before the press"))
	qt.Check(t, qt.HasLen(d.mem.Keys("conn:"), 0))
	qt.Check(t, qt.HasLen(d.events.sharedEvents("shared_session_reused"), 1))

	code := codeFrom(t, pick(t, tc, shownFrom(a), assistantWay(annasFirst)))
	status, out := tokenAt(t, d, "/token", codeExchange(code, verifier))
	qt.Assert(t, qt.Equals(status, fasthttp.StatusOK), qt.Commentf("%v", out))
	qt.Check(t, qt.Equals(readToken(t, out["access_token"]).Subject, "sub-of-anna"))
}

// Point 1: prompt=none for an AI app stays refused, with a live shared session
// too, and stores nothing.
func TestAnAIAppsPromptNoneIsRefused(t *testing.T) {
	d, tc := signedInApp(t)
	flows, sessions := len(d.mem.Keys("flow:")), len(d.mem.Keys("sess:"))

	for name, client := range map[string]*azugo.TestClient{"signed in": tc, "not signed in": d.app.TestClient()} {
		a := d.ask(t, client, aiAsk("v", url.Values{"prompt": {"none"}}))
		qt.Check(t, qt.Equals(errorAt(t, a.location), "login_required"), qt.Commentf("%s: %d %s", name, a.status, a.body))
		qt.Check(t, qt.StringContains(a.location, aiReturn+"?"))
	}
	qt.Check(t, qt.Equals(len(d.mem.Keys("flow:")), flows))
	qt.Check(t, qt.Equals(len(d.mem.Keys("sess:")), sessions))
}

// Point 1: a request that demands a fresh sign-in still goes to the provider.
func TestAnAIAppsDemandForAFreshSignInGoesUpstream(t *testing.T) {
	d, tc := signedInApp(t)
	// The directory states no authentication time, so the test gives the way one.
	id, sh := sharedOf(t, d.mem, tc)
	sh.Ways[0].AuthTime = time.Now().Unix()
	qt.Assert(t, qt.IsNil(d.mem.ReplaceShared(context.Background(), id, sh)))
	atTime(t, d.mem, time.Unix(sh.Ways[0].AuthTime+600, 0))

	for name, extra := range map[string]url.Values{
		"prompt=login":   {"prompt": {"login"}},
		"max_age=0":      {"max_age": {"0"}},
		"max_age passed": {"max_age": {"599"}},
		"select_account": {"prompt": {"select_account"}},
	} {
		a := d.ask(t, tc, aiAsk("v", extra))
		qt.Check(t, qt.StringContains(a.location, d.lanes.entra.url), qt.Commentf("%s: %d %s %s", name, a.status, a.location, a.body))
	}
	// A max_age the sign-in already held meets is answered, as for every app.
	a := d.ask(t, tc, aiAsk("v", url.Values{"max_age": {"600"}}))
	qt.Check(t, qt.Equals(a.status, fasthttp.StatusOK), qt.Commentf("%s", a.location))

	// A way the shared session does not hold.
	other := d.app.TestClient()
	cookie := seedShared(t, d.mem, "sub-of-anna", "", aWay("webEid"))
	a = got(t)(other.Get("/authorize?"+aiAsk("v", nil).Encode(), asBrowser(other), other.WithCookie(sharedCookie, cookie)))
	qt.Check(t, qt.StringContains(a.location, d.lanes.entra.url), qt.Commentf("%d %s", a.status, a.body))
}

// Point 2: an AI app's sign-in makes the shared session, so an app opens with no
// second sign-in; neither side's end ends the other.
func TestAnAIAppsSignInOpensTheApps(t *testing.T) {
	d := aiApp(t)
	tc := d.app.TestClient()
	verifier := randomToken(32)
	page := d.signInAs(t, tc, annasOID, aiAsk(verifier, nil))
	qt.Assert(t, qt.Equals(page.status, fasthttp.StatusOK), qt.Commentf("%s", page.body))
	code := codeFrom(t, pick(t, tc, page, assistantWay(annasFirst)))
	status, conn := tokenAt(t, d, "/token", codeExchange(code, verifier))
	qt.Assert(t, qt.Equals(status, fasthttp.StatusOK), qt.Commentf("%v", conn))

	app := answeredApp(t, d.app, d.mem, tc, "sso-app", ssoReturn)
	for _, s := range sessionsOf(t, d.mem) {
		if s.Assistant != "" {
			qt.Check(t, qt.Equals(s.Shared, ""), qt.Commentf("the connection is outside the shared session"))
		}
	}

	// Ending the connection leaves the app.
	status, _ = tokenAt(t, d, "/revoke", url.Values{"token": {conn["refresh_token"].(string)}, "client_id": {aiClient}})
	qt.Assert(t, qt.Equals(status, fasthttp.StatusOK))
	qt.Check(t, qt.Equals(app.renews(), fasthttp.StatusOK))
}

func TestSigningOutOfAnAppLeavesTheAssistantConnected(t *testing.T) {
	d, tc := signedInApp(t)
	verifier := randomToken(32)
	page := d.ask(t, tc, aiAsk(verifier, nil))
	code := codeFrom(t, pick(t, tc, shownFrom(page), assistantWay(annasFirst)))
	status, conn := tokenAt(t, d, "/token", codeExchange(code, verifier))
	qt.Assert(t, qt.Equals(status, fasthttp.StatusOK), qt.Commentf("%v", conn))

	got(t)(tc.Get("/logout?client_id=sso-app&redirect_uri=" + url.QueryEscape("https://sso.example/")))
	qt.Check(t, qt.HasLen(d.mem.Keys("shared:"), 0))
	status, out := tokenAt(t, d, "/token", appRefreshForm(conn["refresh_token"].(string)))
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK), qt.Commentf("%v", out))
}

// Point 3: the end counts from the first sign-in. A later sign-in by the same
// person, of an app, a signing client or an AI app, never moves it, and every
// session made ends with it; after it a fresh sign-in starts a new one.
func TestTheEndCountsFromTheFirstSignIn(t *testing.T) {
	d := aiApp(t)
	t.Cleanup(func() { clock = time.Now })
	start := time.Now().Truncate(time.Second)
	atTime(t, d.mem, start)

	tc := d.app.TestClient()
	d.appSignIn(t, tc, "sso-app", ssoReturn, annasOID)
	end := start.Add(sessionLifetime)
	qt.Assert(t, qt.IsTrue(d.sharedEnd(t, tc).Equal(end)), qt.Commentf("%v", d.sharedEnd(t, tc)))

	atTime(t, d.mem, start.Add(9*time.Hour))
	// A signing client signs in afresh, as ever.
	b := d.ask(t, tc, appAsk("signer", signerReturn))
	qt.Check(t, qt.StringContains(b.location, d.lanes.entra.url), qt.Commentf("to the provider: %s", b.location))
	qt.Check(t, qt.Not(qt.StringContains(b.location, "prompt=")), qt.Commentf("nothing new asked of it: %s", b.location))
	a := d.appSignIn(t, tc, "signer", signerReturn, annasOID)
	_, signer := sessionOf(t, d.mem, codeAt(t, a, signerReturn))
	qt.Check(t, qt.Equals(signer.LoginMethod, "upstream"))
	qt.Check(t, qt.IsTrue(signer.ExpiresAt.Equal(end)), qt.Commentf("%v, want %v", signer.ExpiresAt, end))
	qt.Check(t, qt.IsTrue(d.sharedEnd(t, tc).Equal(end)), qt.Commentf("moved to %v", d.sharedEnd(t, tc)))

	page := d.signInAs(t, tc, annasOID, aiAsk("v", url.Values{"prompt": {"login"}}))
	qt.Assert(t, qt.Equals(page.status, fasthttp.StatusOK), qt.Commentf("%s", page.body))
	qt.Check(t, qt.IsTrue(d.sharedEnd(t, tc).Equal(end)))
	for _, s := range sessionsOf(t, d.mem) {
		qt.Check(t, qt.IsFalse(s.ExpiresAt.After(end)), qt.Commentf("%+v", s))
	}

	// At the end nothing is answered, and a fresh sign-in starts a new one.
	atTime(t, d.mem, end)
	at := d.ask(t, tc, aiAsk("v", nil))
	qt.Check(t, qt.StringContains(at.location, d.lanes.entra.url), qt.Commentf("%d %s", at.status, at.body))
	old, _, _ := strings.Cut(tc.Cookies()[sharedCookie], ".")
	d.appSignIn(t, tc, "sso-app", ssoReturn, annasOID)
	id, sh := sharedOf(t, d.mem, tc)
	qt.Check(t, qt.Not(qt.Equals(id, old)))
	qt.Check(t, qt.IsTrue(sh.ExpiresAt.Equal(end.Add(sessionLifetime))), qt.Commentf("%v", sh.ExpiresAt))
}

// Point 3: a fresh sign-in moves the end only when less than an hour of it is
// left; then the same shared session gets a whole lifetime from that sign-in.
func TestASignInInTheLastHourStartsTheNextDay(t *testing.T) {
	for _, c := range []struct {
		name  string
		left  time.Duration
		moves bool
	}{
		{"61 minutes left", 61 * time.Minute, false},
		{"exactly an hour left", time.Hour, false},
		{"59 minutes left", 59 * time.Minute, true},
		{"a millisecond left", time.Millisecond, true},
	} {
		for _, client := range []struct{ id, back string }{{"signer", signerReturn}, {"sso-app", ssoReturn}} {
			t.Run(c.name+" "+client.id, func(t *testing.T) {
				d := aiApp(t)
				start := time.Now().Truncate(time.Second)
				atTime(t, d.mem, start)
				tc := d.app.TestClient()
				d.appSignIn(t, tc, "sso-app", ssoReturn, annasOID)
				id, _ := sharedOf(t, d.mem, tc)
				first := start.Add(sessionLifetime)

				at := first.Add(-c.left)
				atTime(t, d.mem, at)
				q := appAsk(client.id, client.back)
				q.Set("prompt", "login")
				asked := d.ask(t, tc, q)
				loc, err := url.Parse(asked.location)
				qt.Assert(t, qt.IsNil(err))
				state := loc.Query().Get("state")
				var f session.Flow
				qt.Assert(t, qt.IsNil(json.Unmarshal([]byte(d.mem.Entries()["flow:"+state]), &f)), qt.Commentf("%s", asked.location))
				d.lanes.entra.answer(directoryUserinfo(annasOID))
				d.lanes.entra.expect(f.Nonce, annasOID)
				a := complete(t, tc, entraPath, state)

				want := first
				if c.moves {
					want = at.Add(sessionLifetime)
				}
				now, sh := sharedOf(t, d.mem, tc)
				qt.Check(t, qt.Equals(now, id), qt.Commentf("the same shared session"))
				qt.Check(t, qt.IsTrue(sh.ExpiresAt.Equal(want)), qt.Commentf("%v, want %v", sh.ExpiresAt, want))
				_, sess := sessionOf(t, d.mem, codeAt(t, a, client.back))
				qt.Check(t, qt.IsTrue(sess.ExpiresAt.Equal(want)), qt.Commentf("%v, want %v", sess.ExpiresAt, want))

				// The store keeps the shared session to its end, the old one's
				// time passed included.
				atTime(t, d.mem, want.Add(-time.Nanosecond))
				_, err = d.mem.LoadShared(context.Background(), id)
				qt.Check(t, qt.IsNil(err))
			})
		}
	}
}

// Point 3: an app session made before the end moved keeps its own end, stays
// recorded under the shared session, and a sign-out after the move ends it with
// the rest.
func TestASignOutAfterTheEndMovedEndsEveryApp(t *testing.T) {
	d := aiApp(t)
	start := time.Now().Truncate(time.Second)
	atTime(t, d.mem, start)
	tc := d.app.TestClient()
	d.appSignIn(t, tc, "sso-app", ssoReturn, annasOID)
	before := answeredApp(t, d.app, d.mem, tc, "sso-app", ssoReturn)
	first := start.Add(sessionLifetime)

	atTime(t, d.mem, first.Add(-30*time.Minute))
	verifier, challenge := pkce()
	q := appAsk("signer", signerReturn)
	q.Set("code_challenge", challenge)
	asked := d.ask(t, tc, q)
	loc, err := url.Parse(asked.location)
	qt.Assert(t, qt.IsNil(err))
	state := loc.Query().Get("state")
	var f session.Flow
	qt.Assert(t, qt.IsNil(json.Unmarshal([]byte(d.mem.Entries()["flow:"+state]), &f)), qt.Commentf("%s", asked.location))
	d.lanes.entra.answer(directoryUserinfo(annasOID))
	d.lanes.entra.expect(f.Nonce, annasOID)
	a := complete(t, tc, entraPath, state)
	after := redeemed(t, d.app, d.mem, "signer", signerReturn, codeAt(t, a, signerReturn), verifier)

	sess, err := d.mem.LoadSession(context.Background(), before.sid)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsTrue(sess.ExpiresAt.Equal(first)), qt.Commentf("it keeps its own end: %v", sess.ExpiresAt))
	id, _ := sharedOf(t, d.mem, tc)
	apps, err := d.mem.SharedApps(context.Background(), id)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(apps, map[string]string{"sso-app": before.sid, "signer": after.sid}))

	got(t)(tc.Get("/logout?client_id=sso-app&redirect_uri=" + url.QueryEscape("https://sso.example/")))
	before.ended(t, d.mem)
	after.ended(t, d.mem)
}

// Point 3: another person's sign-in in the last hour moves nothing of the first
// person's: it ends it.
func TestAnotherPersonInTheLastHourEndsTheFirst(t *testing.T) {
	d := aiApp(t)
	start := time.Now().Truncate(time.Second)
	atTime(t, d.mem, start)
	tc := d.app.TestClient()
	d.appSignIn(t, tc, "sso-app", ssoReturn, annasOID)
	annas := answeredApp(t, d.app, d.mem, tc, "sso-app", ssoReturn)
	id, _ := sharedOf(t, d.mem, tc)

	at := start.Add(sessionLifetime - 30*time.Minute)
	atTime(t, d.mem, at)
	d.appSignIn(t, tc, "signer", signerReturn, janissOID)
	now, sh := sharedOf(t, d.mem, tc)
	qt.Check(t, qt.Not(qt.Equals(now, id)))
	qt.Check(t, qt.Equals(sh.Subject, "sub-of-janis"))
	qt.Check(t, qt.IsTrue(sh.ExpiresAt.Equal(at.Add(sessionLifetime))))
	annas.ended(t, d.mem)
}

// Point 3: an AI app connected from the shared session ends with it.
func TestAConnectionFromTheSharedSessionEndsWithIt(t *testing.T) {
	d := aiApp(t)
	start := time.Now().Truncate(time.Second)
	atTime(t, d.mem, start)
	tc := d.app.TestClient()
	d.appSignIn(t, tc, "sso-app", ssoReturn, annasOID)

	atTime(t, d.mem, start.Add(sessionLifetime-time.Hour))
	verifier := randomToken(32)
	page := d.ask(t, tc, aiAsk(verifier, nil))
	code := codeFrom(t, pick(t, tc, shownFrom(page), assistantWay(annasFirst)))
	status, conn := tokenAt(t, d, "/token", codeExchange(code, verifier))
	qt.Assert(t, qt.Equals(status, fasthttp.StatusOK), qt.Commentf("%v", conn))

	atTime(t, d.mem, start.Add(sessionLifetime))
	status, out := tokenAt(t, d, "/token", appRefreshForm(conn["refresh_token"].(string)))
	qt.Check(t, qt.Equals(status, fasthttp.StatusBadRequest), qt.Commentf("%v", out))
}

// Point 4: what happens in the browser between the page and the press fails the
// press closed.
func TestThePressFailsWhenTheSharedSessionIsNotTheSame(t *testing.T) {
	for name, between := range map[string]func(t *testing.T, d *aiDeployment, tc *azugo.TestClient){
		"a sign-out": func(t *testing.T, _ *aiDeployment, tc *azugo.TestClient) {
			got(t)(tc.Get("/logout?client_id=sso-app&redirect_uri=" + url.QueryEscape("https://sso.example/")))
		},
		"the end": func(t *testing.T, d *aiDeployment, tc *azugo.TestClient) {
			atTime(t, d.mem, d.sharedEnd(t, tc))
		},
		"a sign-out and a new sign-in": func(t *testing.T, d *aiDeployment, tc *azugo.TestClient) {
			got(t)(tc.Get("/logout?client_id=sso-app&redirect_uri=" + url.QueryEscape("https://sso.example/")))
			d.appSignIn(t, tc, "sso-app", ssoReturn, annasOID)
		},
		"another person": func(t *testing.T, d *aiDeployment, tc *azugo.TestClient) {
			d.appSignIn(t, tc, "signer", signerReturn, janissOID)
		},
	} {
		for _, fresh := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				d, tc := signedInApp(t)
				var page shown
				if fresh {
					page = d.signInAs(t, tc, annasOID, aiAsk("v", url.Values{"prompt": {"login"}}))
				} else {
					page = shownFrom(d.ask(t, tc, aiAsk("v", nil)))
				}
				qt.Assert(t, qt.Equals(page.status, fasthttp.StatusOK), qt.Commentf("%s", page.body))
				between(t, d, tc)
				before := codesIn(d)
				pressRefused(t, pick(t, tc, page, assistantWay(annasFirst)))
				qt.Check(t, qt.Equals(codesIn(d), before))
			})
		}
	}
}

// Point 4: another person's shared cookie with this page is refused, though the
// first person's shared session still lives.
func TestAnothersSharedCookieDoesNotPressThePage(t *testing.T) {
	d, tc := signedInApp(t)
	page := shownFrom(d.ask(t, tc, aiAsk("v", nil)))

	janis := d.app.TestClient()
	d.appSignIn(t, janis, "sso-app", ssoReturn, janissOID)
	for _, cookie := range []string{janis.Cookies()[sharedCookie], ""} {
		page = shownFrom(d.ask(t, tc, aiAsk("v", nil)))
		a := got(t)(tc.PostForm(page.action, map[string]any{"way": assistantWay(annasFirst), "csrf": page.token},
			asBrowser(tc), tc.WithHeader("Origin", selfOriginInTests), tc.WithCookie(sharedCookie, cookie)))
		pressRefused(t, a)
	}
}

// Point 4: the same person signing in again keeps the shared session, so a page
// shown before it, in another tab, still connects; each of two tabs connects.
func TestTwoTabsOfTheSamePersonBothConnect(t *testing.T) {
	d, tc := signedInApp(t)
	one := shownFrom(d.ask(t, tc, aiAsk("v", nil)))
	two := shownFrom(d.ask(t, tc, aiAsk("v", nil)))
	d.appSignIn(t, tc, "signer", signerReturn, annasOID)

	codeFrom(t, pick(t, tc, one, assistantWay(annasFirst)))
	codeFrom(t, pick(t, tc, two, assistantWay(annasSecond)))
	pressRefused(t, pick(t, tc, one, assistantWay(annasFirst)))
}

// A link from another page only shows the page: no code without the press, and
// the press is refused from another origin or with another browser's token, or
// with a ticket or a request that was changed.
func TestAnAIAppsPageCannotBePressedForThePerson(t *testing.T) {
	d, tc := signedInApp(t)
	before := codesIn(d)
	a := d.ask(t, tc, aiAsk("attackers-verifier", nil))
	page := shownFrom(a)
	qt.Check(t, qt.Equals(a.location, ""))
	qt.Check(t, qt.Equals(codesIn(d), before))

	attacker := d.app.TestClient()
	theirs := d.signInAs(t, attacker, janissOID, aiAsk("v", nil))
	form := map[string]any{"way": assistantWay(annasFirst), "csrf": page.token}
	for name, c := range map[string]struct {
		action, csrf, origin string
	}{
		"another origin":           {page.action, page.token, "https://evil.example"},
		"no origin":                {page.action, page.token, ""},
		"another browser's token":  {page.action, theirs.token, selfOriginInTests},
		"a changed ticket":         {page.action + "x", page.token, selfOriginInTests},
		"the other browser's page": {theirs.action, page.token, selfOriginInTests},
	} {
		form["csrf"] = c.csrf
		opts := []azugo.TestClientOption{asBrowser(tc)}
		if c.origin != "" {
			opts = append(opts, tc.WithHeader("Origin", c.origin))
		}
		r := got(t)(tc.PostForm(c.action, form, opts...))
		qt.Check(t, qt.Not(qt.Equals(r.status, fasthttp.StatusSeeOther)), qt.Commentf("%s: %d %s", name, r.status, r.location))
		qt.Check(t, qt.Not(qt.StringContains(r.location, "code=")), qt.Commentf("%s", name))
	}
}

func TestAForgedAddressOrClientIsNotAnsweredFromTheSharedSession(t *testing.T) {
	d, tc := signedInApp(t)
	sessions := len(d.mem.Keys("sess:"))

	for name, extra := range map[string]url.Values{
		"a forged return address": {"redirect_uri": {"https://evil.example/cb"}},
		"a tampered client id":    {"client_id": {aiClient + "x"}},
		"no client id":            {"client_id": nil},
	} {
		a := d.ask(t, tc, aiAsk("v", extra))
		qt.Check(t, qt.Equals(a.location, ""), qt.Commentf("%s: sent nowhere", name))
		qt.Check(t, qt.HasLen(ways(a.body), 0), qt.Commentf("%s", name))
	}
	qt.Check(t, qt.Equals(len(d.mem.Keys("sess:")), sessions))
}

// Rights taken away while the shared session lives: a person the register no
// longer holds is not answered from it, and an assistant taken away after the
// page was shown is not connected.
func TestRightsTakenAwayWhileTheSharedSessionLives(t *testing.T) {
	d, tc := signedInApp(t)

	page := shownFrom(d.ask(t, tc, aiAsk("v", nil)))
	d.register.assistants[personKeyOf(annasOID)] = []rolebyte.Assistant{annasSecond}
	a := pick(t, tc, page, assistantWay(annasFirst))
	qt.Check(t, qt.Equals(a.status, fasthttp.StatusForbidden), qt.Commentf("%d %s", a.status, a.location))

	d.register.memberships = nil
	gone := d.ask(t, tc, aiAsk("v", nil))
	qt.Check(t, qt.StringContains(gone.location, d.lanes.entra.url), qt.Commentf("%d %s", gone.status, gone.body))
	refused := d.events.sharedEvents("shared_session_refused")
	qt.Assert(t, qt.HasLen(refused, 1))
	qt.Check(t, qt.Equals(refused[0]["reason"], any(refusedMembership)))
}

// Point 5: the page names the person, the same from the shared session and after
// a fresh sign-in, with a way to sign in again that goes to the provider; when
// another person then signs in, the first one's app sessions end.
func TestThePageNamesThePersonAndOffersAFreshSignIn(t *testing.T) {
	d, tc := signedInApp(t)
	app := answeredApp(t, d.app, d.mem, tc, "sso-app", ssoReturn)

	for name, body := range map[string]string{
		"from the shared session": d.ask(t, tc, aiAsk("v", url.Values{"acr_values": nil})).body,
		"after a sign-in":         d.signInAs(t, d.app.TestClient(), annasOID, aiAsk("v", nil)).body,
	} {
		m := againRe.FindStringSubmatch(body)
		qt.Assert(t, qt.IsNotNil(m), qt.Commentf("%s: %s", name, body))
		qt.Check(t, qt.Equals(m[1], "You are signed in as <b>Directory Person</b>"), qt.Commentf("%s", name))
		qt.Check(t, qt.Equals(m[3], "Not you? Sign in again"), qt.Commentf("%s", name))
	}

	page := d.ask(t, tc, aiAsk("v", url.Values{"acr_values": nil}))
	link := html.UnescapeString(againRe.FindStringSubmatch(page.body)[2])
	u, err := url.Parse(link)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(u.Path, "/authorize"))
	qt.Check(t, qt.Equals(u.Host, ""))
	qt.Check(t, qt.Equals(u.Query().Get("prompt"), "login"))
	for _, kept := range []string{"client_id", "redirect_uri", "state", "code_challenge", "resource", "scope"} {
		qt.Check(t, qt.Equals(u.Query().Get(kept), aiAsk("v", nil).Get(kept)), qt.Commentf("%s", kept))
	}

	// The link shows the sign-in page, and its way goes to the provider.
	signIn := got(t)(tc.Get(link, asBrowser(tc)))
	qt.Assert(t, qt.DeepEquals(ways(signIn.body), []string{"upstream"}), qt.Commentf("%d %s", signIn.status, signIn.body))
	s := shownFrom(signIn)
	sent := choose(t, tc, s, "upstream", s.token, selfOriginInTests)
	loc, err := url.Parse(sent.location)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.StringContains(sent.location, d.lanes.entra.url))
	qt.Check(t, qt.Equals(loc.Query().Get("prompt"), "login"))

	var f session.Flow
	state := loc.Query().Get("state")
	qt.Assert(t, qt.IsNil(json.Unmarshal([]byte(d.mem.Entries()["flow:"+state]), &f)))
	d.lanes.entra.answer(directoryUserinfo(janissOID))
	d.lanes.entra.expect(f.Nonce, janissOID)
	theirs := complete(t, tc, entraPath, state)
	qt.Check(t, qt.DeepEquals(ways(theirs.body), []string{assistantWay(janissOwn)}), qt.Commentf("%d %s", theirs.status, theirs.body))
	app.ended(t, d.mem)
}

// Point 5: a request that names its way has the link go straight to the provider.
func TestSigningInAgainWithANamedWayGoesToTheProvider(t *testing.T) {
	d, tc := signedInApp(t)
	page := d.ask(t, tc, aiAsk("v", nil))
	link := html.UnescapeString(againRe.FindStringSubmatch(page.body)[2])
	a := got(t)(tc.Get(link, asBrowser(tc)))
	qt.Check(t, qt.StringContains(a.location, d.lanes.entra.url), qt.Commentf("%d %s", a.status, a.body))
	qt.Check(t, qt.StringContains(a.location, "prompt=login"))
}

// Point 5: the name is escaped; with no name the line is left out, never an
// identifier; the page speaks Latvian; a person with no assistant sees whose
// sign-in it is.
func TestTheNameOnThePage(t *testing.T) {
	d := aiApp(t)
	page := func(t *testing.T, name, subject string, extra ...azugo.TestClientOption) answer {
		tc := d.app.TestClient()
		cookie := seedShared(t, d.mem, subject, "", aWay("upstream"))
		id, _, _ := strings.Cut(cookie, ".")
		sh, err := d.mem.LoadShared(context.Background(), id)
		qt.Assert(t, qt.IsNil(err))
		sh.Name = name
		qt.Assert(t, qt.IsNil(d.mem.ReplaceShared(context.Background(), id, sh)))

		return got(t)(tc.Get("/authorize?"+aiAsk("v", nil).Encode(),
			append([]azugo.TestClientOption{asBrowser(tc), tc.WithCookie(sharedCookie, cookie)}, extra...)...))
	}

	a := page(t, `<script>alert("x")</script>`, "sub-of-anna")
	qt.Check(t, qt.Not(qt.StringContains(a.body, "<script>alert")), qt.Commentf("%s", a.body))
	qt.Check(t, qt.StringContains(a.body, "&lt;script&gt;alert"))

	// No name: the sentence is left out and the way to sign in again stays.
	a = page(t, "", "sub-of-anna")
	qt.Check(t, qt.Not(qt.HasLen(ways(a.body), 0)))
	qt.Check(t, qt.Not(qt.StringContains(a.body, "You are signed in")))
	qt.Check(t, qt.Not(qt.StringContains(a.body, "sub-of-anna")))
	qt.Check(t, qt.StringContains(a.body, `<div class="who"><a href="/authorize?`), qt.Commentf("%s", a.body))
	qt.Check(t, qt.StringContains(a.body, "Not you? Sign in again"))

	tc := d.app.TestClient()
	a = page(t, "Anna Kalniņa", "sub-of-anna", tc.WithHeader("Accept-Language", "lv"))
	qt.Check(t, qt.StringContains(a.body, "Jūs pieslēdzāties kā <b>Anna Kalniņa</b>"), qt.Commentf("%s", a.body))
	qt.Check(t, qt.StringContains(a.body, "Tas neesat jūs? Pieslēdzieties no jauna"))

	d.register.assistants[personKeyOf(annasOID)] = nil
	a = page(t, "Anna Kalniņa", "sub-of-anna")
	qt.Check(t, qt.Equals(a.status, fasthttp.StatusForbidden))
	qt.Check(t, qt.StringContains(a.body, "You are signed in as <b>Anna Kalniņa</b>"), qt.Commentf("%s", a.body))
}

// Point 2: the card's sign-in for an AI app makes the shared session too.
func TestACardSignInForAnAIAppMakesTheSharedSession(t *testing.T) {
	t.Setenv("WEBEID_ENGINE_URL", "http://localhost:9998")
	register := &fakeResolver{
		memberships: memberships("01TENANTACME"),
		assistants:  map[string][]rolebyte.Assistant{rolebyte.PersonKey("sub-" + annasCode): {annasFirst}},
	}
	app, mem := registryApp(t, sharedRegistry+`
  - client_id: card-assistant
    kind: ai_app
    type: public
    audience: https://mcp.example/mcp
    enabled: true
    redirect_uris: [http://localhost:33418/callback]
    methods: [webEid]
    scopes: [projects/task:view]
`, func(a *authbytecore.App) {
		a.SetWebEID(whoseCard{})
		a.SetIdentities(byCode{})
		a.SetScopeResolver(register)
	})
	tc := app.TestClient()

	q := aiAsk("v", url.Values{"client_id": {"card-assistant"}, "scope": nil, "acr_values": nil})
	p := showCardPage(t, tc, q)
	b, _ := json.Marshal(map[string]string{"nonce": p.nonce, "origin": selfOriginInTests, "code": annasCard})
	page := shownFrom(postCard(t, tc, p, p.state, string(b), p.token, selfOriginInTests))
	qt.Assert(t, qt.Equals(page.status, fasthttp.StatusOK), qt.Commentf("%s", page.body))
	_, sh := sharedOf(t, mem, tc)
	qt.Check(t, qt.Equals(sh.Subject, "sub-"+annasCode))
	a := pick(t, tc, page, assistantWay(annasFirst))
	qt.Check(t, qt.StringContains(a.location, "code="), qt.Commentf("%d %s", a.status, a.body))
}

// Point 3: the ways a later sign-in adds end with the first sign-in too, so an
// app or an AI app answered from the shared session afterwards does not outlive
// it.
func TestAnswersAfterALaterSignInEndWithTheFirst(t *testing.T) {
	d := aiApp(t)
	start := time.Now().Truncate(time.Second)
	atTime(t, d.mem, start)
	tc := d.app.TestClient()
	d.appSignIn(t, tc, "sso-app", ssoReturn, annasOID)
	end := start.Add(sessionLifetime)

	atTime(t, d.mem, start.Add(9*time.Hour))
	d.appSignIn(t, tc, "signer", signerReturn, annasOID)
	answeredApp(t, d.app, d.mem, tc, "sso-app", ssoReturn)
	page := d.ask(t, tc, aiAsk("v", nil))
	qt.Assert(t, qt.Equals(page.status, fasthttp.StatusOK), qt.Commentf("%s", page.location))
	for _, s := range sessionsOf(t, d.mem) {
		qt.Check(t, qt.IsFalse(s.ExpiresAt.After(end)), qt.Commentf("%v past %v", s.ExpiresAt, end))
	}
	_, sh := sharedOf(t, d.mem, tc)
	for _, w := range sh.Ways {
		qt.Check(t, qt.IsFalse(w.Ends.After(end)), qt.Commentf("%s: %v past %v", w.Method, w.Ends, end))
	}
}

// A lowered session lifetime reaches a new sign-in at once, though the shared
// session it joins was made under the longer one.
func TestALoweredLifetimeReachesNewSignIns(t *testing.T) {
	d := aiApp(t)
	start := time.Now().Truncate(time.Second)
	atTime(t, d.mem, start)
	tc := d.app.TestClient()
	d.appSignIn(t, tc, "sso-app", ssoReturn, annasOID)

	d.core.Config().SessionTTL = 2 * time.Hour
	a := d.appSignIn(t, tc, "signer", signerReturn, annasOID)
	_, sess := sessionOf(t, d.mem, codeAt(t, a, signerReturn))
	qt.Check(t, qt.IsTrue(sess.ExpiresAt.Equal(start.Add(2*time.Hour))), qt.Commentf("%v", sess.ExpiresAt))
	qt.Check(t, qt.IsTrue(d.sharedEnd(t, tc).Equal(start.Add(sessionLifetime))), qt.Commentf("%v", d.sharedEnd(t, tc)))
}

// unreadableShared is the session store while it cannot read a shared session.
type unreadableShared struct {
	*sessiontest.Memory

	down bool
}

func (s *unreadableShared) LoadShared(ctx context.Context, id string) (*session.Shared, error) {
	if s.down {
		return nil, errors.New("the store is away")
	}

	return s.Memory.LoadShared(ctx, id)
}

// Point 4: a shared session that cannot be read at the press is an outage, not a
// changed sign-in: 503, no security event of one, and the page still connects
// once the store is back.
func TestAPressWhileTheStoreIsAwayKeepsTheTicket(t *testing.T) {
	d, tc := signedInApp(t)
	store := &unreadableShared{Memory: d.mem}
	d.core.SetSessionStore(store)
	page := shownFrom(d.ask(t, tc, aiAsk("v", nil)))
	qt.Assert(t, qt.Equals(page.status, fasthttp.StatusOK), qt.Commentf("%s", page.body))

	store.down = true
	before := len(d.events.events)
	a := pick(t, tc, page, assistantWay(annasFirst))
	qt.Check(t, qt.Equals(a.status, fasthttp.StatusServiceUnavailable), qt.Commentf("%d %s", a.status, a.body))
	for _, ev := range d.events.events[before:] {
		qt.Check(t, qt.Not(qt.Equals(ev.Attributes["kind"], any("login"))), qt.Commentf("%v", ev.Attributes))
		qt.Check(t, qt.Not(qt.StringContains(fmt.Sprint(ev.Attributes), "assistant choice")))
	}

	store.down = false
	codeFrom(t, pick(t, tc, page, assistantWay(annasFirst)))
}
