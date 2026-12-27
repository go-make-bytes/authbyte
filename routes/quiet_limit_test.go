package routes

import (
	"net/url"
	"os"
	"testing"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

const tooManyQuiet = "too many quiet sign-in asks from this address"

// limitedApp is the shared-session deployment with the two limits set and the
// forwarded address trusted, so that a test can ask from addresses of its own.
// The counts live in the application's cache: this needs a live Valkey
// (VALKEY_TEST_URL).
func limitedApp(t *testing.T, ordinary, quiet string) (*azugo.TestApp, *azugo.TestClient, func(string) azugo.TestClientOption, func() int) {
	t.Helper()

	valkey := os.Getenv("VALKEY_TEST_URL")
	if valkey == "" {
		t.Skip("VALKEY_TEST_URL is not set")
	}
	t.Setenv("CACHE_CONNECTION", valkey)
	t.Setenv("CACHE_KEY_PREFIX", "authbyte-limit-test-"+randomToken(6))
	t.Setenv("SIGN_IN_RATE_LIMIT", ordinary)
	t.Setenv("SIGN_IN_QUIET_RATE_LIMIT", quiet)
	t.Setenv("REVERSE_PROXY_TRUSTED_IPS", "*")
	app, mem, _ := sharedApp(t, nil)
	tc := app.TestClient()

	return app, tc,
		func(ip string) azugo.TestClientOption { return tc.WithHeader("X-Forwarded-For", ip) },
		func() int { return len(mem.Keys("flow:")) + len(mem.Keys("code:")) }
}

// backWith is the error an answer carries back to redirectURI.
func backWith(t *testing.T, a answer, redirectURI string) (code, description string) {
	t.Helper()

	loc, err := url.Parse(a.location)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(loc.Scheme+"://"+loc.Host+loc.Path, redirectURI), qt.Commentf("%d %s", a.status, a.body))

	return loc.Query().Get("error"), loc.Query().Get("error_description")
}

func quietAsk() url.Values { return url.Values{"prompt": {"none"}} }

func TestQuietAsksHaveALimitOfTheirOwn(t *testing.T) {
	_, tc, from, stored := limitedApp(t, "3", "5")
	one, two := from("203.0.113.1"), from("203.0.113.2")

	// The quiet asks are answered up to their own limit, which is above the
	// ordinary one.
	for i := 1; i <= 5; i++ {
		code, description := backWith(t, authorizeIn(t, tc, "plain-card", plainReturn, quietAsk(), one), plainReturn)
		qt.Assert(t, qt.Equals(code, "login_required"), qt.Commentf("ask %d", i))
		qt.Assert(t, qt.Equals(description, "the person must sign in"), qt.Commentf("ask %d", i))
	}

	// The next goes back to the application as an error it understands.
	over := authorizeIn(t, tc, "plain-card", plainReturn, quietAsk(), one)
	qt.Check(t, qt.Equals(over.status, fasthttp.StatusFound))
	qt.Check(t, qt.Equals(over.header["Cache-Control"], "no-store"))
	code, description := backWith(t, over, plainReturn)
	qt.Check(t, qt.Equals(code, "login_required"))
	qt.Check(t, qt.Equals(description, tooManyQuiet))
	loc, err := url.Parse(over.location)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(loc.Query().Get("state"), "spa-state"))
	qt.Check(t, qt.Equals(loc.Query().Get("iss"), "http://localhost:8080"))

	// The quiet asks took nothing from the ordinary limit, which is as it was.
	for i := 1; i <= 3; i++ {
		a := authorizeIn(t, tc, "plain-card", plainReturn, nil, one)
		qt.Assert(t, qt.Equals(a.status, fasthttp.StatusOK), qt.Commentf("page %d", i))
	}
	qt.Check(t, qt.Equals(authorizeIn(t, tc, "plain-card", plainReturn, nil, one).status, fasthttp.StatusTooManyRequests))

	// Another address has a count of its own.
	_, description = backWith(t, authorizeIn(t, tc, "plain-card", plainReturn, quietAsk(), two), plainReturn)
	qt.Check(t, qt.Equals(description, "the person must sign in"))
	qt.Check(t, qt.Not(qt.Equals(stored(), 0)), qt.Commentf("the three pages' flows"))
}

// A quiet ask over its limit is sent only to a return address registered for the
// client it names: anything else gets the cannot-start page, as under it.
func TestAQuietAskOverItsLimitIsNoOpenRedirect(t *testing.T) {
	_, tc, from, stored := limitedApp(t, "0", "1")
	one := from("203.0.113.1")
	authorizeIn(t, tc, "plain-card", plainReturn, quietAsk(), one)

	for name, ask := range map[string][2]string{
		"an address not registered":  {"plain-card", "https://evil.example/cb"},
		"another client's address":   {"plain-card", secondReturn},
		"a client nobody registered": {"stranger", "https://evil.example/cb"},
	} {
		a := authorizeIn(t, tc, ask[0], ask[1], quietAsk(), one)
		qt.Check(t, qt.Equals(a.status, fasthttp.StatusBadRequest), qt.Commentf("%s", name))
		qt.Check(t, qt.Equals(a.location, ""), qt.Commentf("%s", name))
	}
	qt.Check(t, qt.Equals(stored(), 0))
}

// Over its limit a quiet ask is not answered from the browser's shared session
// either: nothing is minted and nothing stored.
func TestAQuietAskOverItsLimitMintsNothing(t *testing.T) {
	_, tc, from, stored := limitedApp(t, "0", "1")
	one := from("203.0.113.1")
	first, _ := signInByCard(t, tc, "plain-card", plainReturn, annasCard, one)
	qt.Assert(t, qt.Not(qt.Equals(codeAt(t, first, plainReturn), "")))

	under := authorizeIn(t, tc, "second-app", secondReturn, quietAsk(), one)
	qt.Assert(t, qt.Not(qt.Equals(codeAt(t, under, secondReturn), "")), qt.Commentf("%s", under.location))
	before := stored()

	over := authorizeIn(t, tc, "second-app", secondReturn, quietAsk(), one)
	code, _ := backWith(t, over, secondReturn)
	qt.Check(t, qt.Equals(code, "login_required"))
	qt.Check(t, qt.Equals(codeAt(t, over, secondReturn), ""))
	qt.Check(t, qt.Equals(stored(), before))
}

// A posted request counts as a query does, and only a request whose one prompt
// is none is a quiet ask.
func TestWhatCountsAsAQuietAsk(t *testing.T) {
	_, tc, from, _ := limitedApp(t, "1", "1")

	post := func(extra url.Values, ip string) answer {
		q := pageQuery("plain-card", plainReturn)
		for k, v := range extra {
			q[k] = v
		}

		// With the browser's binding, so that the post is answered itself.
		return got(t)(tc.PostForm("/authorize", formOf(q), asBrowser(tc), from(ip),
			tc.WithCookie(signInCookie, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")))
	}
	_, description := backWith(t, post(quietAsk(), "203.0.113.1"), plainReturn)
	qt.Check(t, qt.Equals(description, "the person must sign in"))
	_, description = backWith(t, post(quietAsk(), "203.0.113.1"), plainReturn)
	qt.Check(t, qt.Equals(description, tooManyQuiet))
	qt.Check(t, qt.Equals(post(nil, "203.0.113.1").status, fasthttp.StatusOK))

	// Each of these takes the one ordinary request of its address, so the page
	// after it is refused.
	for ip, prompt := range map[string][]string{
		"203.0.113.2": {"login"},
		"203.0.113.3": {"none login"},
		"203.0.113.4": {"none", "login"},
		"203.0.113.5": {"", "none"},
		"203.0.113.6": {"NONE"},
	} {
		authorizeIn(t, tc, "plain-card", plainReturn, url.Values{"prompt": prompt}, from(ip))
		a := authorizeIn(t, tc, "plain-card", plainReturn, nil, from(ip))
		qt.Check(t, qt.Equals(a.status, fasthttp.StatusTooManyRequests), qt.Commentf("prompt %q", prompt))
	}
}

// Zero turns the quiet limit off, and the ordinary one stays.
func TestTheQuietLimitCanBeTurnedOff(t *testing.T) {
	_, tc, from, _ := limitedApp(t, "1", "0")
	one := from("203.0.113.1")

	for i := 1; i <= 8; i++ {
		_, description := backWith(t, authorizeIn(t, tc, "plain-card", plainReturn, quietAsk(), one), plainReturn)
		qt.Assert(t, qt.Equals(description, "the person must sign in"), qt.Commentf("ask %d", i))
	}
	qt.Check(t, qt.Equals(authorizeIn(t, tc, "plain-card", plainReturn, nil, one).status, fasthttp.StatusOK))
	qt.Check(t, qt.Equals(authorizeIn(t, tc, "plain-card", plainReturn, nil, one).status, fasthttp.StatusTooManyRequests))
}
