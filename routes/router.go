// Package routes registers the Identity/Auth HTTP endpoints.
package routes

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	authbytecore "github.com/go-make-bytes/authbyte"

	"azugo.io/azugo"
	azugoconfig "azugo.io/azugo/config"
	"azugo.io/azugo/healthz"
	"azugo.io/azugo/middleware"
)

type router struct {
	*authbytecore.App

	// operatorMark is the operator's mark the sign-in page shows at its foot,
	// read once at start; nil when the deployment names none.
	operatorMark []byte

	// reader answers the service-only person reads; nil means the identity store
	// itself (set only by tests).
	reader personReader
	// codeReads records each identity code read; nil means the service's own
	// audit recorder (set only by tests).
	codeReads codeReadRecorder
}

// Init registers all routes on the application.
func Init(a *authbytecore.App) error {
	r := &router{App: a}

	// Health + discovery (anonymous). /healthz is liveness; /readyz is a
	// dependency-aware readiness probe (pings Redis + PostgreSQL).
	a.Get("/healthz", healthz.Handler())
	a.Get("/readyz", r.readyz)
	a.Get("/.well-known/jwks.json", r.jwks)
	a.Get("/.well-known/openid-configuration", r.discovery)

	// User login (Authorization Code + PKCE + DPoP). A request that names no way
	// is shown this service's sign-in page, whose choice comes back to
	// /authorize/choice; both are limited per client address, the quiet asks
	// (prompt=none) under a limit of their own. The authorization
	// endpoint takes a GET and a form POST alike [OIDC Core §3.1.2.1].
	if file := a.Config().SignInOperatorMarkFile; file != "" {
		mark, err := os.ReadFile(file)
		if err != nil {
			return fmt.Errorf("sign-in operator mark: %w", err)
		}
		r.operatorMark = mark
	}
	limited := signInLimit(a.Config().SignInRate())
	authorize := r.limitAuthorize(a.Config().SignInQuietRate(), limited(r.authorize))
	a.Get("/authorize", authorize)
	a.Post("/authorize", authorize)
	a.Post("/authorize/choice", limited(r.choose))
	// An AI app's sign-in ends with the person's choice of assistant, counted
	// like the choice of way.
	a.Post("/authorize/assistant", limited(r.chooseAssistant))
	if a.Config().WebEIDEnabled() {
		// The card read on the page: its answer, counted like the choice.
		a.Post("/authorize/card", limited(r.cardAnswer))
	}
	a.Get("/signin/language", r.chooseLanguage)
	a.Get("/signin/{name}", r.signinAsset)
	// Each provider answers on its own path, so an answer can only be for a
	// sign-in sent to that provider [RFC 9700 §4.4.2.2].
	for _, e := range a.Upstreams().Entries() {
		if coreRoute(e.ReturnPath) {
			return fmt.Errorf("upstream %s: return path %s is one of this service's own routes", e.Name, e.ReturnPath)
		}
		a.Get(e.ReturnPath, r.callbackFor(e))
	}

	// Logout (front-channel): clears the server session and, for eParaksts-
	// federated logins, bounces the browser through the eParaksts IdP logout so
	// its ~10-minute SSO cookie is cleared (otherwise a shared device logs the
	// next user in as the previous one).
	a.Get("/logout", r.logout)

	// Token endpoint (authorization_code | client_credentials | refresh_token).
	a.Post("/token", r.token)

	// Revocation (server to server): a client ends its session at the authority
	// before it sends the browser through /logout.
	a.Post("/revoke", r.revoke)

	// Internal identity (valid user token required).
	identityGroup := a.Group("/identity")
	identityGroup.Use(a.AuthClient().Authenticate())
	identityGroup.Get("", r.identity)
	identityGroup.Post("/persons", r.registerPerson)
	identityGroup.Post("/persons/lines", r.personLines)
	identityGroup.Get("/persons/{personSub}/code", r.personCode)
	// The AI apps connected as assistants: a person's own, and, for a workspace's
	// administrator, an assistant's.
	identityGroup.Get("/connections", r.ownConnections)
	identityGroup.Delete("/connections/{id}", r.signOutOwnConnection)
	identityGroup.Get("/assistants/{assistant}/connections", r.assistantConnections)
	identityGroup.Delete("/assistants/{assistant}/connections/{id}", r.signOutAssistantConnection)
	identityGroup.Delete("/assistants/{assistant}/connections", r.endAssistantConnections)

	// Development conveniences (guarded by configuration; never on in prod).
	if dir := a.Config().DemoDir; dir != "" {
		r.registerDemo(dir)
	}

	return nil
}

// signInLimit limits a sign-in route per client address, under its own name so
// its counts are its own. A refusal answers 429 with Retry-After [RFC 6585 §4];
// the routes' own answers, which carry a flow's state, are kept by no cache.
// coreRoute reports whether path is one of this service's own routes or lies
// under one of its route families, where no provider's answer may arrive.
func coreRoute(path string) bool {
	for _, p := range []string{"/healthz", "/readyz", "/.well-known", "/authorize", "/signin", "/logout", "/token",
		"/revoke", "/identity", "/demo"} {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}

	return false
}

func signInLimit(rate *azugoconfig.RateLimit) func(azugo.RequestHandler) azugo.RequestHandler {
	limit := middleware.RateLimit(rate, middleware.RateLimitName("sign-in"))

	return func(next azugo.RequestHandler) azugo.RequestHandler {
		limited := limit(next)

		return func(ctx *azugo.Context) {
			ctx.Header.Set("Cache-Control", "no-store")
			limited(ctx)
		}
	}
}

// randomToken returns a URL-safe random identifier of n bytes of entropy.
func randomToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)

	return base64.RawURLEncoding.EncodeToString(b)
}

// requestURL reconstructs the absolute URL of the current request (scheme,
// host, path) for DPoP htu matching.
//
// It starts from the connection's own scheme and the request's own host. The
// first value of X-Forwarded-Proto and X-Forwarded-Host replaces them only when
// the connection's peer is a proxy the service trusts
// (REVERSE_PROXY_TRUSTED_IPS), so that behind a TLS-ending proxy the htu matches
// the public address the client signed its proof for. A forwarded scheme other
// than http or https is ignored, and so is a forwarded host that is not a plain
// host or host:port. This is the rule the shared proof check applies on the
// /identity routes. A trusted proxy must set both headers itself, replacing any
// a client sent.
//
// ctx.IsTrustedProxy judges the connection's peer, not the client address the
// real-address middleware takes from headers. ctx.IsTLS and ctx.Host are not
// used: they pick among several forwarded values by another rule.
func requestURL(ctx *azugo.Context) string {
	scheme := "http"
	if ctx.Context().IsTLS() {
		scheme = "https"
	}

	host := string(ctx.Context().Host())

	if ctx.IsTrustedProxy() {
		switch p := strings.ToLower(firstForwardedValue(ctx.Header.Get("X-Forwarded-Proto"))); p {
		case "http", "https":
			scheme = p
		}

		if h := firstForwardedValue(ctx.Header.Get("X-Forwarded-Host")); isHostPort(h) {
			host = h
		}
	}

	return scheme + "://" + host + ctx.Path()
}

// isHostPort reports whether h is a host or host:port and nothing more: a
// hostname of letters, digits, hyphens and dots, an IPv4 address, or an IPv6
// address in square brackets, with an optional port of 1 to 65535.
func isHostPort(h string) bool {
	if strings.HasPrefix(h, "[") {
		lit, rest, closed := strings.Cut(h[1:], "]")
		// ParseIP also refuses a zone ("%eth0"); the colon refuses a bracketed
		// IPv4 address.
		if !closed || net.ParseIP(lit) == nil || !strings.Contains(lit, ":") {
			return false
		}

		return rest == "" || (rest[0] == ':' && isPort(rest[1:]))
	}

	host, port, hasPort := strings.Cut(h, ":")
	if hasPort && !isPort(port) {
		return false
	}

	return host != "" && strings.IndexFunc(host, func(r rune) bool {
		return (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && r != '-' && r != '.'
	}) < 0
}

// isPort reports whether p is a port number of 1 to 65535 in plain digits.
func isPort(p string) bool {
	n, err := strconv.ParseUint(p, 10, 16)

	return err == nil && len(p) <= 5 && n >= 1
}

// firstForwardedValue returns the first, trimmed value of a possibly
// comma-separated forwarded header (e.g. "https, http").
func firstForwardedValue(v string) string {
	if v == "" {
		return ""
	}

	if i := strings.IndexByte(v, ','); i >= 0 {
		v = v[:i]
	}

	return strings.TrimSpace(v)
}
