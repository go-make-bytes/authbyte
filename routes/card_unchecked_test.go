package routes

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	authbytecore "github.com/go-make-bytes/authbyte"
	"github.com/go-make-bytes/authbyte/webeid"

	"github.com/gmb-lib/go-authbyte/authclient"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

var alertRe = regexp.MustCompile(`<div class="alert[^"]*" role="alert">[^<]*</div>`)

// A card the engine could not check is not a wrong card: the page says so, as a
// passing fault, and nobody is signed in. A token the engine refuses reads as
// before.
func TestACardTheEngineCouldNotCheckIsNotAWrongCard(t *testing.T) {
	const unchecked = "The card could not be checked just now."
	const refused = "Check the card is in the reader"

	for _, c := range []struct {
		name       string
		engine     int
		code       string
		status     int
		says, hide string
	}{
		{"the revocation service failed", http.StatusBadGateway, "err:webeid:ocspRequestFailed", fasthttp.StatusServiceUnavailable, unchecked, refused},
		{"the engine is away", http.StatusServiceUnavailable, "", fasthttp.StatusServiceUnavailable, unchecked, refused},
		{"the engine does not take our call", http.StatusUnauthorized, "err:request:unauthorized", fasthttp.StatusServiceUnavailable, unchecked, refused},
		{"the engine trusts nothing yet", http.StatusServiceUnavailable, "err:webeid:trustNotLoaded", fasthttp.StatusServiceUnavailable, unchecked, refused},
		{"the token is refused", http.StatusUnauthorized, "err:webeid:tokenSignatureInvalid", fasthttp.StatusUnauthorized, refused, unchecked},
		{"the certificate is refused", http.StatusUnprocessableEntity, "err:webeid:signingCertificateInvalid", fasthttp.StatusUnauthorized, refused, unchecked},
	} {
		t.Run(c.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"access_token":"t","token_type":"DPoP","expires_in":300}`))
			})
			mux.HandleFunc("/auth/validate", func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(c.engine)
				_, _ = fmt.Fprintf(w, `{"status":%d,"code":%q}`, c.engine, c.code)
			})
			engine := httptest.NewServer(mux)
			defer engine.Close()
			ac, err := authclient.New(&authclient.Configuration{
				IssuerURL: engine.URL, ServiceClientID: "svc:test", ServiceClientSecret: "test",
			})
			qt.Assert(t, qt.IsNil(err))

			t.Setenv("WEBEID_ENGINE_URL", engine.URL)
			app, mem := registryApp(t, methodsRegistry, func(a *authbytecore.App) {
				a.SetWebEID(webeid.New(ac, engine.URL, "svc:web-eid", "webeid:validate"))
				a.SetIdentities(oneIdentity{})
			})
			tc := app.TestClient()

			p := showCardPage(t, tc, pageQuery("every-way", everyReturn))
			a := postCard(t, tc, p, p.state, cardToken(p.nonce, selfOriginInTests), p.token, selfOriginInTests)
			qt.Check(t, qt.Equals(a.status, c.status))
			qt.Check(t, qt.Equals(a.location, ""))
			alert := alertRe.FindString(a.body)
			qt.Check(t, qt.StringContains(alert, c.says))
			qt.Check(t, qt.Not(qt.StringContains(alert, c.hide)))

			// The page offers the card again, and the answered challenge is spent.
			qt.Check(t, qt.StringContains(a.body, `<form id="card"`))
			_, err = mem.ConsumeFlow(t.Context(), p.state)
			qt.Check(t, qt.IsNotNil(err))
		})
	}
}
