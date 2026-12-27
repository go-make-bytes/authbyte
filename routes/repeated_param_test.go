package routes

import (
	"net/url"
	"testing"

	"github.com/gmb-lib/go-authbyte/dpop"
	authbytecore "github.com/go-make-bytes/authbyte"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// [RFC 6749 §3.1]: a parameter given more than once is refused at the client's
// own address as invalid_request, and nothing is stored or minted for it.
func TestAParameterGivenTwiceIsRefused(t *testing.T) {
	app, mem, _ := sharedApp(t, nil)
	tc := app.TestClient()
	// A browser somebody is signed in to, so that a request the service let
	// through would be answered with a code.
	first, _ := signInByCard(t, tc, "plain-card", plainReturn, annasCard)
	qt.Assert(t, qt.Not(qt.Equals(codeAt(t, first, plainReturn), "")))
	stored := func() int { return len(mem.Keys("flow:")) + len(mem.Keys("code:")) }
	before := stored()

	base := pageQuery("second-app", secondReturn).Encode()
	for _, more := range []string{
		"&prompt=&prompt=login",
		"&prompt=none&prompt=login",
		"&response_type=code",
		"&state=another",
		"&state=",
		"&code_challenge=another",
		"&code_challenge_method=plain",
		"&tenant=a&tenant=b",
		"&max_age=1000&max_age=0",
		"&acr_values=&acr_values=webEid",
		"&unheard_of=1&unheard_of=1",
	} {
		a := got(t)(tc.Get("/authorize?"+base+more, asBrowser(tc)))
		qt.Check(t, qt.Equals(a.status, fasthttp.StatusFound), qt.Commentf("%s: %s", more, a.body))
		loc, err := url.Parse(a.location)
		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.Equals(loc.Host, "second.example"), qt.Commentf("%s: %s", more, a.location))
		qt.Check(t, qt.Equals(loc.Query().Get("error"), "invalid_request"), qt.Commentf("%s: %s", more, a.location))
		qt.Check(t, qt.Equals(loc.Query().Get("code"), ""), qt.Commentf("%s", more))
	}

	// A posted request is read the same way.
	body := base + "&prompt=&prompt=login"
	posted := got(t)(tc.Post("/authorize", []byte(body), asBrowser(tc),
		tc.WithHeader("Content-Type", "application/x-www-form-urlencoded"),
		tc.WithCookie(signInCookie, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")))
	qt.Check(t, qt.StringContains(posted.location, "error=invalid_request"), qt.Commentf("%d %s", posted.status, posted.body))
	qt.Check(t, qt.Equals(stored(), before))

	// The client or the return address twice names no one address to answer at:
	// the cannot-start page, even when both values are the registered one.
	for _, more := range []string{
		"&client_id=second-app",
		"&client_id=stranger",
		"&redirect_uri=" + url.QueryEscape(secondReturn),
		"&redirect_uri=" + url.QueryEscape("https://evil.example/cb"),
	} {
		a := got(t)(tc.Get("/authorize?"+base+more, asBrowser(tc)))
		qt.Check(t, qt.Equals(a.status, fasthttp.StatusBadRequest), qt.Commentf("%s: %s", more, a.body))
		qt.Check(t, qt.Equals(a.location, ""), qt.Commentf("%s", more))
	}
	qt.Check(t, qt.Equals(stored(), before))

	// resource may be given more than once [RFC 8707 §2]; for an application
	// that reads none it changes nothing.
	a := got(t)(tc.Get("/authorize?"+base+"&resource=https%3A%2F%2Fa.example&resource=https%3A%2F%2Fb.example", asBrowser(tc)))
	qt.Check(t, qt.Not(qt.Equals(codeAt(t, a, secondReturn), "")), qt.Commentf("%d %s", a.status, a.location))
}

// The token endpoint refuses a repeated parameter too [RFC 6749 §3.2], before
// anything it names is used, and logs the refusal.
func TestATokenRequestWithAParameterGivenTwiceIsRefused(t *testing.T) {
	var core *authbytecore.App
	app, mem := signInApp(t, func(a *authbytecore.App) { core = a })
	logs := observe(t, core)
	e := newEdge(t, app)

	in := seedSignIn(t, mem, "product-spa", productRedirect)
	exchange := func() url.Values {
		return url.Values{
			"grant_type": {"authorization_code"}, "code": {in.code}, "code_verifier": {in.verifier},
			"client_id": {"product-spa"}, "redirect_uri": {productRedirect},
		}
	}
	for _, name := range []string{"grant_type", "code", "code_verifier", "client_id", "redirect_uri"} {
		form := exchange()
		form.Add(name, "caller-text")
		logs.TakeAll()
		status, body := e.post("/token", form)
		qt.Check(t, qt.Equals(status, fasthttp.StatusUnprocessableEntity), qt.Commentf("%s: %s", name, body["_raw"]))
		qt.Check(t, qt.StringContains(body["_raw"].(string), name), qt.Commentf("%s", name))
		qt.Check(t, qt.IsNil(body["access_token"]))
		line := refusedLine(t, logs, name, in.code, in.verifier, in.sid, "caller-text")
		qt.Check(t, qt.Equals(line, "request authorization_code product-spa"), qt.Commentf("%s", name))
	}

	// A multipart form is read the same way.
	multipart := "--b\r\nContent-Disposition: form-data; name=\"grant_type\"\r\n\r\nauthorization_code\r\n"
	for range 2 {
		multipart += "--b\r\nContent-Disposition: form-data; name=\"code\"\r\n\r\n" + in.code + "\r\n"
	}
	multipart += "--b--\r\n"
	// The edge holds the server's nonce by now, so one request is enough.
	proof, err := dpop.GenerateProof(e.key, fasthttp.MethodPost, "http://"+testHost+"/token", "", e.nonce)
	qt.Assert(t, qt.IsNil(err))
	tc := app.TestClient()
	resp, err := tc.Post("/token", []byte(multipart), tc.WithHost(testHost), tc.WithHeader("DPoP", proof),
		tc.WithHeader("Content-Type", "multipart/form-data; boundary=b"))
	answered := got(t)(resp, err)
	status, raw := answered.status, answered.body
	qt.Check(t, qt.Equals(status, fasthttp.StatusUnprocessableEntity), qt.Commentf("%s", raw))

	// None of those took the code; resource alone may be repeated.
	form := exchange()
	form["resource"] = []string{"https://a.example", "https://b.example"}
	status, body := e.post("/token", form)
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK), qt.Commentf("%s", body["_raw"]))
}

// An AI app is answered in the token endpoint's own words.
func TestAnAssistantsRepeatedParameterIsAnInvalidRequest(t *testing.T) {
	d := aiApp(t)
	tc := d.app.TestClient()
	verifier := randomToken(32)
	page := d.signInAs(t, tc, annasOID, aiAsk(verifier, nil))
	code := codeFrom(t, pick(t, tc, page, assistantWay(annasFirst)))

	form := codeExchange(code, verifier)
	form.Add("code", code)
	status, out := tokenAt(t, d, "/token", form)
	qt.Check(t, qt.Equals(status, fasthttp.StatusBadRequest), qt.Commentf("%v", out))
	qt.Check(t, qt.Equals(out["error"], any("invalid_request")))

	status, out = tokenAt(t, d, "/token", codeExchange(code, verifier))
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK), qt.Commentf("%v", out))
}
