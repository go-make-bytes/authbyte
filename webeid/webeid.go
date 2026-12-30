// Package webeid is the adapter to the Web eID engine's STATELESS
// authentication-token validation. The Auth service owns the challenge nonce
// (made as its sign-in page shows the card) and calls the engine's POST /auth/validate
// server-to-server with a DPoP-bound service token, receiving the validated
// eID subject which is then mapped to an internal identity.
//
// The auth token itself is opaque here — it is produced by web-eid.js on the
// SPA (the browser extension + native app read the card) and forwarded verbatim.
package webeid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"azugo.io/azugo"

	"github.com/gmb-lib/go-authbyte/authclient"
)

// Subject is the validated eID identity returned by the engine's stateless
// /auth/validate (mirrors go-web-eid's SubjectResponse).
type Subject struct {
	CommonName  string `json:"commonName"`
	IDCode      string `json:"idCode"`
	CountryCode string `json:"countryCode"`
	GivenName   string `json:"givenName"`
	Surname     string `json:"surname"`
}

// ErrUnavailable marks a check the engine did not make: it did not answer in
// time, it or a service it asks failed, or the call to it could not be made.
// The card was not judged, and the same answer may pass later.
var ErrUnavailable = errors.New("webeid: the card could not be checked")

// callTimeout is the longest one check is waited for, the service token
// included. The engine's own wait for a revocation answer is shorter.
const callTimeout = 15 * time.Second

// Adapter calls the Web eID engine's stateless validate endpoint.
type Adapter struct {
	auth        *authclient.Client
	validateURL string
	audience    string
	scope       string
	timeout     time.Duration
}

// New builds an Adapter targeting engineBaseURL's /auth/validate, authenticating
// with a service token for audience/scope minted via ac.
func New(ac *authclient.Client, engineBaseURL, audience, scope string) *Adapter {
	return &Adapter{
		auth:        ac,
		validateURL: strings.TrimSuffix(engineBaseURL, "/") + "/auth/validate",
		audience:    audience,
		scope:       scope,
		timeout:     callTimeout,
	}
}

// validateRequest is the engine's ValidateRequest body.
type validateRequest struct {
	AuthToken json.RawMessage `json:"authToken"`
	Nonce     string          `json:"nonce"`
}

// Validate sends the auth token + the expected challenge nonce to the engine and
// returns the validated subject. A token the engine refuses (400, 401 or 422
// with a code of its verdicts: an invalid token, a mismatched nonce, a failed
// certificate check) is an error; a check it did not make is an error that
// matches ErrUnavailable. Either way there is no subject.
func (a *Adapter) Validate(ctx *azugo.Context, authToken json.RawMessage, nonce string) (*Subject, error) {
	if len(authToken) == 0 {
		return nil, fmt.Errorf("webeid: empty auth token")
	}
	if nonce == "" {
		return nil, fmt.Errorf("webeid: empty challenge nonce")
	}

	body, err := json.Marshal(validateRequest{AuthToken: authToken, Nonce: nonce})
	if err != nil {
		// The token is not JSON.
		return nil, fmt.Errorf("webeid: auth token: %w", err)
	}

	// The request's own context is pooled and is not handed to the transport's
	// goroutines; its values, the correlation id among them, are.
	bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), a.timeout)
	defer cancel()

	resp, err := a.auth.DoService(bounded, a.audience, a.scope, http.MethodPost, a.validateURL, nil, body)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if resp.StatusCode/100 != 2 {
		code := problemCode(resp.Body)
		if refuses(resp.StatusCode, code) {
			return nil, fmt.Errorf("webeid: engine validate: refused with %d %s", resp.StatusCode, code)
		}

		return nil, fmt.Errorf("%w: the engine answered %d %s", ErrUnavailable, resp.StatusCode, code)
	}

	var subj Subject
	if err := json.Unmarshal(resp.Body, &subj); err != nil {
		return nil, fmt.Errorf("%w: the engine's answer: %w", ErrUnavailable, err)
	}

	return &subj, nil
}

// verdictPrefix begins the code of every answer in which the engine speaks of
// the card or its token.
const verdictPrefix = "err:webeid:"

var codeShape = regexp.MustCompile(`^err(:[a-zA-Z0-9]{1,64}){2}$`)

// problemCode is the code of the engine's problem answer, or "" when there is
// none of a code's shape.
func problemCode(body []byte) string {
	var p struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(body, &p) != nil || !codeShape.MatchString(p.Code) {
		return ""
	}

	return p.Code
}

// refuses reports whether the answer is the engine's verdict on the token. The
// status alone does not say: the engine answers 401 also when it does not take
// the call, and 400 or 422 when it does not read it.
func refuses(status int, code string) bool {
	switch status {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusUnprocessableEntity:
		return strings.HasPrefix(code, verdictPrefix)
	}

	return false
}
