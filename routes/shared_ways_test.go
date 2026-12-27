package routes

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	authbytecore "github.com/go-make-bytes/authbyte"
	"github.com/go-make-bytes/authbyte/identity"
	"github.com/go-make-bytes/authbyte/store"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

const (
	twoWaysReturn = "https://two-ways.example/cb"

	// twoWaysClient takes the card and the directory, with single sign-on.
	twoWaysClient = `  - client_id: two-ways
    type: public
    audience: two-ways-api
    enabled: true
    redirect_uris: [https://two-ways.example/cb]
    methods: [webEid, upstream]
    single_sign_on: true
`
)

// samePerson is the identity store of a person known by their card and by their
// directory alike.
type samePerson struct{}

func (samePerson) EnsureMapping(context.Context, string, store.Profile) (string, bool, error) {
	return "sub-of-anna", false, nil
}

// byCard signs Anna in with her card through the client that takes both ways.
func byCard(t *testing.T, tc *azugo.TestClient, opts ...azugo.TestClientOption) {
	t.Helper()

	_, challenge := pkce()
	q := requestFor("two-ways", twoWaysReturn, challenge)
	q.Set("prompt", "login")
	p := showCardPage(t, tc, q, opts...)
	qt.Assert(t, qt.Equals(p.status, fasthttp.StatusOK), qt.Commentf("%s", p.body))
	tok, err := json.Marshal(map[string]string{"nonce": p.nonce, "origin": selfOriginInTests, "code": annasCard})
	qt.Assert(t, qt.IsNil(err))
	a := postCard(t, tc, p, p.state, string(tok), p.token, selfOriginInTests, opts...)
	qt.Assert(t, qt.Not(qt.Equals(codeAt(t, a, twoWaysReturn), "")), qt.Commentf("%d %s", a.status, a.body))
}

// A sign-in by the directory joins the person's shared session. With the current
// secret the card proved before still answers a quiet ask for it; with a replaced
// one it does not, or an old cookie and the weaker way would give the stronger.
// Either way it is one session, so a sign-out ends it.
func TestAReplacedSecretBringsNoStrongerWayAlong(t *testing.T) {
	t.Setenv("WEBEID_ENGINE_URL", "http://localhost:9998")

	for _, replaced := range []bool{false, true} {
		reg := strings.Replace(aiRegistry, "sign_in_clients:\n", "sign_in_clients:\n"+twoWaysClient, 1)
		d := aiAppOf(t, reg, func(a *authbytecore.App) {
			a.SetWebEID(whoseCard{})
			a.SetIdentities(samePerson{})
		})
		tc := d.app.TestClient()
		byCard(t, tc)
		held := tc.Cookies()[sharedCookie]
		id, _, _ := strings.Cut(held, ".")
		if replaced {
			// The next sign-in's answer went to another holder of the cookie.
			other := d.app.TestClient()
			byCard(t, other, other.WithCookie(sharedCookie, held))
		}

		d.appSignIn(t, tc, "sso-app", "https://sso.example/cb", annasOID)
		joined, _, _ := strings.Cut(tc.Cookies()[sharedCookie], ".")
		qt.Check(t, qt.Equals(joined, id), qt.Commentf("replaced: %v", replaced))

		asked := authorizeIn(t, tc, "two-ways", twoWaysReturn, url.Values{"prompt": {"none"}, "acr_values": {identity.LoginWebEID}})
		if replaced {
			qt.Check(t, qt.Equals(errorAt(t, asked.location), "login_required"))
		} else {
			_, sess := sessionOf(t, d.mem, codeAt(t, asked, twoWaysReturn))
			qt.Check(t, qt.Equals(sess.LoginMethod, identity.LoginWebEID))
		}

		// The way just proved answers in both.
		quiet := authorizeIn(t, tc, "sso-app", "https://sso.example/cb", url.Values{"prompt": {"none"}})
		qt.Check(t, qt.Not(qt.Equals(codeAt(t, quiet, "https://sso.example/cb"), "")), qt.Commentf("replaced: %v", replaced))
	}
}
