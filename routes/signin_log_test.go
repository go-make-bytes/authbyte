package routes

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/gmb-lib/go-authbyte/dpop"
	"github.com/gmb-lib/go-platform-kit/observability"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// loggedApp is the assistant deployment with every line, at every level, read by
// the test, behind the redaction the service starts with.
func loggedApp(t *testing.T) (*aiDeployment, *observer.ObservedLogs) {
	t.Helper()

	d := aiApp(t)
	core, logs := observer.New(zapcore.DebugLevel)
	qt.Assert(t, qt.IsNil(d.core.ReplaceLogger(zap.New(core))))
	observability.EnableRedaction(d.core.App, nil)

	return d, logs
}

func logText(logs *observer.ObservedLogs) string {
	var out strings.Builder
	for _, e := range logs.All() {
		fmt.Fprintln(&out, e.Level, e.Message, e.ContextMap())
	}

	return out.String()
}

// No line of a whole sign-in holds its state, challenge, provider code or the
// assistant page's ticket: the request log names the path alone.
func TestSignInValuesAreNotLogged(t *testing.T) {
	d, logs := loggedApp(t)
	tc := d.app.TestClient()

	const state = "state-that-must-not-be-logged"

	ask := aiAsk(randomToken(32), url.Values{"state": {state}})
	page := d.signInAs(t, tc, annasOID, ask)
	qt.Assert(t, qt.Equals(page.status, fasthttp.StatusOK), qt.Commentf("%s", page.body))

	action, err := url.Parse(page.action)
	qt.Assert(t, qt.IsNil(err))
	ticket := action.Query().Get("ticket")
	qt.Assert(t, qt.Not(qt.Equals(ticket, "")))

	picked := pick(t, tc, page, assistantWay(annasFirst))
	sent, err := url.Parse(picked.location)
	qt.Assert(t, qt.IsNil(err))

	// Neither a query nor a referrer's reaches the request log, on any path: a
	// token request that wrongly carries one included.
	resp, err := tc.Post("/token?client_secret=secret-in-a-query", []byte("grant_type=client_credentials"), tc.WithHost(testHost),
		tc.WithHeader("Content-Type", "application/x-www-form-urlencoded"),
		tc.WithHeader("Referer", "https://app.example/page?token=referrers-secret#part"))
	qt.Assert(t, qt.IsNil(err))
	fasthttp.ReleaseResponse(resp)

	all := logText(logs)
	for _, secret := range []string{
		state, ask.Get("code_challenge"), ticket, sent.Query().Get("code"), "the-providers-code",
		"secret-in-a-query", "referrers-secret", "response_type=", "client_id=claude-code", "ticket=",
	} {
		qt.Check(t, qt.Not(qt.StringContains(all, secret)), qt.Commentf("%s", secret))
	}

	// The lines are there, with the path alone.
	for _, kept := range []string{
		"GET /authorize HTTP/1.1", "POST /authorize/assistant HTTP/1.1", "GET " + entraPath + " HTTP/1.1",
		"POST /token HTTP/1.1",
	} {
		qt.Check(t, qt.StringContains(all, kept))
	}
}

// Over /token, the nonce challenge is a debug line and a refused proof a warning.
func TestTokenNonceChallengeIsNotAWarning(t *testing.T) {
	d, logs := loggedApp(t)
	tc := d.app.TestClient()

	post := func(proof string) {
		resp, err := tc.Post("/token", []byte("grant_type=client_credentials"), tc.WithHost(testHost),
			tc.WithHeader("Content-Type", "application/x-www-form-urlencoded"), tc.WithHeader(headerDPoP, proof))
		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusUnauthorized))
		fasthttp.ReleaseResponse(resp)
	}

	key, err := dpop.GenerateKey()
	qt.Assert(t, qt.IsNil(err))
	proof, err := dpop.GenerateProof(key, fasthttp.MethodPost, "http://"+testHost+"/token", "", "")
	qt.Assert(t, qt.IsNil(err))

	post(proof)
	challenge := logs.TakeAll()

	post("not-a-proof")
	refusal := logs.TakeAll()

	var levels []string
	for _, e := range challenge {
		qt.Check(t, qt.IsTrue(e.Level < zapcore.WarnLevel), qt.Commentf("%s", e.Message))
		if e.Message == "dpop nonce challenge" {
			levels = append(levels, e.Level.String())
		}
	}
	qt.Check(t, qt.DeepEquals(levels, []string{"debug"}))

	var warned []string
	for _, e := range refusal {
		if e.Level == zapcore.WarnLevel {
			warned = append(warned, e.Message)
		}
	}
	qt.Check(t, qt.DeepEquals(warned, []string{"request error"}))
}
