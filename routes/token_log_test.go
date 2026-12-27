package routes

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	authbytecore "github.com/go-make-bytes/authbyte"
	"github.com/go-make-bytes/authbyte/rolebyte"

	"github.com/gmb-lib/go-platform-kit/observability"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// Every request the token endpoint refuses is one log line naming why in a fixed
// word and the grant in another, and nothing of the caller's text.

// refusedLine is the one refusal line logged since the last call, as "reason
// grant client"; every line logged meanwhile is held to carry none of secrets.
func refusedLine(t *testing.T, logs *observer.ObservedLogs, what string, secrets ...string) string {
	t.Helper()

	var lines []string
	for _, e := range logs.TakeAll() {
		fields := e.ContextMap()
		text := fmt.Sprint(e.Message, " ", fields)
		for _, s := range secrets {
			if s != "" {
				qt.Check(t, qt.Not(qt.StringContains(text, s)), qt.Commentf("%s", what))
			}
		}
		if e.Message != "a token request was refused" && e.Message != "a renewal was refused" {
			continue
		}
		qt.Check(t, qt.Equals(e.Level, zapcore.InfoLevel), qt.Commentf("%s", what))
		client, _ := fields["client"].(string)
		lines = append(lines, strings.TrimSpace(fmt.Sprint(fields["reason"], " ", fields["grant"], " ", client)))
	}
	qt.Check(t, qt.HasLen(lines, 1), qt.Commentf("%s: %v", what, lines))
	if len(lines) != 1 {
		return ""
	}

	return lines[0]
}

// observe swaps the started app's logger for one the test reads.
func observe(t *testing.T, app *authbytecore.App) *observer.ObservedLogs {
	t.Helper()

	core, logs := observer.New(zapcore.DebugLevel)
	qt.Assert(t, qt.IsNil(app.ReplaceLogger(zap.New(core))))
	observability.EnableRedaction(app.App, nil)

	return logs
}

func TestARefusedCodeExchangeIsLogged(t *testing.T) {
	register := &fakeResolver{memberships: memberships(orgA)}
	var (
		core  *authbytecore.App
		store *faultStore
	)
	app, mem := signInApp(t, withRegister(register), withFaults(&store), func(a *authbytecore.App) { core = a })
	logs := observe(t, core)
	e := newEdge(t, app)

	check := func(name string, in signIn, form url.Values, status int, want string) {
		t.Helper()

		logs.TakeAll()
		got, body := e.post("/token", form)
		store.heal()
		qt.Check(t, qt.Equals(got, status), qt.Commentf("%s: %s", name, body["_raw"]))
		line := refusedLine(t, logs, name, in.code, in.verifier, in.sid, "edge-secret", "wrong-secret", "caller-text")
		qt.Check(t, qt.Equals(line, want), qt.Commentf("%s", name))
	}
	form := func(in signIn, client, redirect string, more ...string) url.Values {
		f := url.Values{
			"grant_type": {"authorization_code"}, "code": {in.code}, "code_verifier": {in.verifier},
			"client_id": {client}, "redirect_uri": {redirect},
		}
		for i := 0; i+1 < len(more); i += 2 {
			f.Set(more[i], more[i+1])
		}

		return f
	}
	spa := func() signIn { return seedSignIn(t, mem, "product-spa", productRedirect) }

	in := spa()
	missing := form(in, "product-spa", productRedirect)
	missing.Del("code")
	check("no code", in, missing, fasthttp.StatusBadRequest, "request authorization_code product-spa")

	in = seedSignIn(t, mem, "edge-app", edgeRedirect)
	check("no secret", in, form(in, "edge-app", edgeRedirect), fasthttp.StatusUnauthorized, "client authorization_code edge-app")
	check("wrong secret", in, form(in, "edge-app", edgeRedirect, "client_secret", "wrong-secret"),
		fasthttp.StatusUnauthorized, "client authorization_code edge-app")
	// An id the registry does not know is the caller's own text: not written.
	check("unknown client", in, form(in, "caller-text", edgeRedirect), fasthttp.StatusUnauthorized, "client authorization_code")

	in = spa()
	gone := in
	gone.code = "caller-text"
	check("unknown code", in, form(gone, "product-spa", productRedirect),
		fasthttp.StatusUnauthorized, "unknown_code authorization_code product-spa")

	in = spa()
	check("another client's code", in, form(in, "portal-spa", "https://portal.example/callback"),
		fasthttp.StatusUnauthorized, "other_client authorization_code portal-spa")
	in = spa()
	check("another redirect", in, form(in, "product-spa", "https://caller-text.example/"),
		fasthttp.StatusUnauthorized, "redirect authorization_code product-spa")
	in = spa()
	check("another verifier", in, form(in, "product-spa", productRedirect, "code_verifier", "caller-text"),
		fasthttp.StatusUnauthorized, "verifier authorization_code product-spa")

	in = spa()
	qt.Assert(t, qt.IsNil(mem.DeleteSession(context.Background(), in.sid)))
	check("session ended", in, form(in, "product-spa", productRedirect),
		fasthttp.StatusUnauthorized, "session_ended authorization_code product-spa")

	for op, what := range map[string]string{"ConsumeAppCode": "no code read", "LoadSession": "no session read", "SaveRefresh": "no grant written"} {
		in = spa()
		store.fail(op, fault{nth: 1})
		check(what, in, form(in, "product-spa", productRedirect),
			fasthttp.StatusServiceUnavailable, "store authorization_code product-spa")
	}

	in = spa()
	register.memberships = nil
	check("no membership", in, form(in, "product-spa", productRedirect),
		fasthttp.StatusForbidden, "membership authorization_code product-spa")
	in = spa()
	register.err = errors.New("away")
	check("register away", in, form(in, "product-spa", productRedirect),
		fasthttp.StatusBadGateway, "register authorization_code product-spa")
	register.err, register.memberships = nil, memberships(orgA)

	// A grant this service does not answer is not written as the caller sent it.
	check("another grant", signIn{}, url.Values{"grant_type": {"caller-text"}}, fasthttp.StatusUnprocessableEntity, "grant_type other")
	check("no grant", signIn{}, url.Values{}, fasthttp.StatusBadRequest, "request other")

	// Neither the nonce challenge nor a token issued is a refusal.
	in = spa()
	logs.TakeAll()
	status, body := newEdge(t, app).exchange(in, "product-spa", productRedirect)
	qt.Assert(t, qt.Equals(status, fasthttp.StatusOK), qt.Commentf("%s", body["_raw"]))
	for _, l := range logs.All() {
		qt.Check(t, qt.Not(qt.StringContains(l.Message, "refused")))
	}

	logs.TakeAll()
	tc := app.TestClient()
	resp, err := tc.Post("/token", []byte("grant_type=authorization_code"), tc.WithHost(testHost),
		tc.WithHeader("Content-Type", "application/x-www-form-urlencoded"), tc.WithHeader(headerDPoP, "caller-text"))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusUnauthorized))
	fasthttp.ReleaseResponse(resp)
	qt.Check(t, qt.Equals(refusedLine(t, logs, "no proof", "caller-text"), "proof authorization_code"))
}

func TestARefusedServiceTokenIsLogged(t *testing.T) {
	register := &fakeResolver{memberships: []rolebyte.Membership{named(orgA, "Alpha Ltd", "other:read")}}
	var core *authbytecore.App
	app, _ := signInApp(t, withRegister(register), func(a *authbytecore.App) { core = a })
	logs := observe(t, core)

	check := func(name, secret string, more url.Values, status int, want string) {
		t.Helper()

		e := newEdge(t, app)
		if secret != "" {
			e.basic = []string{"svc:caller", secret}
		}
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {"svc:caller"}, "audience": {"svc:target"}}
		for k, v := range more {
			form[k] = v
		}
		logs.TakeAll()
		got, body := e.post("/token", form)
		qt.Check(t, qt.Equals(got, status), qt.Commentf("%s: %s", name, body["_raw"]))
		line := refusedLine(t, logs, name, "caller-secret", "wrong-secret", "caller-text")
		qt.Check(t, qt.Equals(line, want), qt.Commentf("%s", name))
	}

	check("no secret", "", nil, fasthttp.StatusUnauthorized, "client client_credentials svc:caller")
	check("wrong secret", "wrong-secret", nil, fasthttp.StatusUnauthorized, "client client_credentials svc:caller")
	check("another audience", "caller-secret", url.Values{"audience": {"caller-text"}},
		fasthttp.StatusForbidden, "not_granted client_credentials svc:caller")
	check("not a member", "caller-secret", url.Values{"tenant": {orgB}},
		fasthttp.StatusForbidden, "membership client_credentials svc:caller")
	check("no role", "caller-secret", url.Values{"tenant": {orgA}},
		fasthttp.StatusForbidden, "no_role client_credentials svc:caller")
	// A name of no organisation id's shape reaches the register as one nobody
	// holds, which dates nothing.
	register.askedTenant = ""
	check("a malformed organisation", "caller-secret", url.Values{"tenant": {"not-a-company"}},
		fasthttp.StatusForbidden, "membership client_credentials svc:caller")
	qt.Check(t, qt.Equals(register.askedTenant, noCompany))
	register.err = errors.New("away")
	check("register away", "caller-secret", url.Values{"tenant": {orgA}},
		fasthttp.StatusBadGateway, "register client_credentials svc:caller")
}

func TestARefusedExchangeIsLogged(t *testing.T) {
	d, logs := loggedApp(t)
	const mcp, api = "svc:flowbyte-mcp", "svc:flowbyte-integration-api"
	plain := annasPlainToken(t, d)
	connected := d.connected(t)["access_token"].(string)

	check := func(name, client, secret, token, audience, scope string, status int, want string) {
		t.Helper()

		logs.TakeAll()
		got, body := d.exchangeAt(t, client, secret, token, audience, scope)
		qt.Check(t, qt.Equals(got, status), qt.Commentf("%s: %s", name, body["_raw"]))
		var lines []string
		for _, e := range logs.TakeAll() {
			if e.Message == "a token request was refused" {
				lines = append(lines, fmt.Sprint(e.ContextMap()["reason"], " ", e.ContextMap()["grant"], " ", e.ContextMap()["client"]))
				for _, s := range []string{token, secret, "sub-of-anna", "caller-text"} {
					qt.Check(t, qt.Not(qt.StringContains(fmt.Sprint(e.ContextMap()), s)), qt.Commentf("%s", name))
				}
			}
		}
		qt.Check(t, qt.DeepEquals(lines, []string{want + " token_exchange " + client}), qt.Commentf("%s", name))
	}

	check("wrong secret", mcp, "wrong-secret", plain, api, "", fasthttp.StatusUnauthorized, "client")
	check("no such token", mcp, "mcp-secret", "caller-text", api, "", fasthttp.StatusUnauthorized, "subject_token")
	check("another's token", "svc:another", "another-secret", plain, api, "", fasthttp.StatusForbidden, "delegation")
	check("another audience", mcp, "mcp-secret", plain, "svc:rolebyte", "membership:people", fasthttp.StatusForbidden, "not_granted")
	qt.Assert(t, qt.HasLen(d.mem.Keys("conn:"), 1))
	for _, k := range d.mem.Keys("sess:") {
		qt.Assert(t, qt.IsNil(d.mem.DeleteSession(context.Background(), strings.TrimPrefix(k, "sess:"))))
	}
	check("connection ended", mcp, "mcp-secret", connected, api, "projects:read", fasthttp.StatusUnauthorized, "connection")
}

func TestARefusedAssistantCodeExchangeIsLogged(t *testing.T) {
	d, logs := loggedApp(t)
	tc := d.app.TestClient()

	check := func(name string, change func(url.Values), want string) {
		t.Helper()

		verifier := randomToken(32)
		page := d.signInAs(t, tc, annasOID, aiAsk(verifier, url.Values{"prompt": {"login"}}))
		code := codeFrom(t, pick(t, tc, page, assistantWay(annasFirst)))
		form := codeExchange(code, verifier)
		change(form)
		logs.TakeAll()
		status, out := tokenAt(t, d, "/token", form)
		qt.Check(t, qt.Equals(status, fasthttp.StatusBadRequest), qt.Commentf("%s: %v", name, out))
		line := refusedLine(t, logs, name, code, verifier, "caller-text")
		qt.Check(t, qt.Equals(line, want+" authorization_code "+aiClient), qt.Commentf("%s", name))
	}

	check("no verifier", func(f url.Values) { f.Del("code_verifier") }, "request")
	check("another verifier", func(f url.Values) { f.Set("code_verifier", "caller-text") }, "verifier")
	check("another redirect", func(f url.Values) { f.Set("redirect_uri", "https://caller-text.example/") }, "redirect")
	check("unknown code", func(f url.Values) { f.Set("code", "caller-text") }, "unknown_code")
	check("another resource", func(f url.Values) { f.Set("resource", "https://caller-text.example/mcp") }, "resource")
}
