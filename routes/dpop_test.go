package routes

import (
	"testing"

	"azugo.io/azugo"
	"github.com/gmb-lib/go-authbyte/dpop"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// The shared error renderer tells a nonce challenge from a refusal by the
// headers on the response while it renders, so the challenge sets them first.
func TestNonceChallengeHeadersAreSetWhenTheErrorIsRendered(t *testing.T) {
	app := testApp(t)

	var nonce, authenticate string

	render := app.RouterOptions().ErrorHandler
	app.RouterOptions().ErrorHandler = func(ctx *azugo.Context, err error) bool {
		nonce = string(ctx.Response().Header.Peek(headerDPoPNonce))
		authenticate = string(ctx.Response().Header.Peek(headerWWWAuth))

		return render(ctx, err)
	}

	app.Start(t)
	defer app.Stop()

	key, err := dpop.GenerateKey()
	qt.Assert(t, qt.IsNil(err))

	proof, err := dpop.GenerateProof(key, fasthttp.MethodPost, "http://"+testHost+"/token", "", "")
	qt.Assert(t, qt.IsNil(err))

	tc := app.TestClient()
	resp, err := tc.Post("/token", []byte("grant_type=client_credentials"),
		tc.WithHost(testHost),
		tc.WithHeader("Content-Type", "application/x-www-form-urlencoded"),
		tc.WithHeader(headerDPoP, proof))
	qt.Assert(t, qt.IsNil(err))

	defer fasthttp.ReleaseResponse(resp)

	qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusUnauthorized))
	qt.Check(t, qt.Equals(authenticate, `DPoP error="use_dpop_nonce"`))
	qt.Check(t, qt.Not(qt.Equals(nonce, "")))
	// The caller gets the same headers, once each.
	qt.Check(t, qt.Equals(string(resp.Header.Peek(headerDPoPNonce)), nonce))
	qt.Check(t, qt.HasLen(resp.Header.PeekAll(headerDPoPNonce), 1))
	qt.Check(t, qt.HasLen(resp.Header.PeekAll(headerWWWAuth), 1))
	qt.Check(t, qt.Equals(string(resp.Header.Peek(headerWWWAuth)), authenticate))
}
