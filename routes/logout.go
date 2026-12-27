package routes

import (
	pkerrors "github.com/gmb-lib/go-platform-kit/errors"
	"github.com/go-make-bytes/authbyte/signin"

	"azugo.io/azugo"
	"github.com/valyala/fasthttp"
)

// logout is the browser's leg of a sign-out: for eParaksts-federated logins it
// sends the browser on to the eParaksts IdP logout endpoint so its SSO cookie is
// cleared. Without this, the next user on a shared device is silently logged in
// as the previous one — the eParaksts IdP keeps a ~10-minute SSO session, so a
// fresh /authorize is answered from that session instead of prompting for a new
// login.
//
// It is a FRONT-CHANNEL endpoint: the browser MUST navigate here (a top-level
// redirect). A server-to-server call cannot clear a cookie that lives in the
// user's browser on the eParaksts domain. It takes no value that names a session,
// because a browser address is kept in history and logs: the client ends its own
// session server to server first (/revoke). The browser's shared-session cookie,
// when it holds one, ends the shared session and every app session under it.
//
// Query:
//
//	client_id (required) — the client, used to scope the redirect_uri allowlist.
//	redirect_uri (required) — where to land after logout; validated against the
//	 client's registered sign-out landings, a list apart from its sign-in
//	 returns (open-redirect guard).
//	login_method (optional) — the method the session was signed in with; it
//	 decides whether the provider's logout is visited.
//
// @route /logout [get].
func (r *router) logout(ctx *azugo.Context) {
	clientID, err := ctx.Query.String("client_id")
	if err != nil {
		ctx.Error(err)

		return
	}

	redirectURI, err := ctx.Query.String("redirect_uri")
	if err != nil {
		ctx.Error(err)

		return
	}

	// Validate the post-logout redirect_uri against the client's sign-out
	// landings BEFORE redirecting — it is reflected in both our 302 and the IdP's
	// redirect_uri bounce, so an unvalidated value is an open redirect
	// ([RFC 6749 §10.6]); a sign-in return is not a landing
	// ([OIDC RP-Initiated Logout §3.1]).
	if err := r.Registry().ValidatePostLogoutURI(clientID, redirectURI); err != nil {
		ctx.Error(azugo.ParamInvalidError{Name: "redirect_uri", Tag: "registered"})

		return
	}

	// The shared session the browser's cookie names ends with its sign-out, with
	// every app session signed in under it, and the cookie goes: also where the
	// cookie holds a secret a later sign-in replaced. Where the store cannot say
	// or cannot end it, nobody is told they are signed out: the cookie stays, and
	// trying again ends it. An app session whose own end the store then refuses
	// is logged, and lasts to its end.
	id, sh, _, err := r.cookieShared(ctx)
	if err == nil && sh != nil {
		err = r.endShared(ctx, id, sh.Subject, endedSignOut)
	}
	if err != nil {
		r.signOutUnfinished(ctx)

		return
	}
	if sh != nil {
		clearCookie(ctx, sharedCookie)
	}

	method := ""
	if m := ctx.Query.StringOptional("login_method"); m != nil {
		method = *m
	}

	// The provider the method names, whose own session a federated method's
	// sign-out also clears.
	entry := r.Upstreams().ByMethod(method)
	federated := entry != nil && entry.Provider.FederatedMethod(method)
	r.Audit().Logout(ctx, "", method, federated)

	if federated {
		if idpLogout := entry.Provider.LogoutURL(redirectURI); idpLogout != "" {
			// Front-channel: navigate to the upstream IdP's logout, which clears its
			// SSO cookie and then redirects the browser back to redirectURI. A
			// provider with no logout endpoint falls through to the local redirect.
			// External IdP target (cross-origin) — bypass same-origin sanitizing.
			ctx.RedirectUnsafe(idpLogout)

			return
		}
	}

	// Non-federated (e.g. Web eID card login) — no IdP cookie to clear.
	// Post-logout target may be cross-origin — bypass same-origin sanitizing.
	ctx.RedirectUnsafe(redirectURI)
}

// signOutUnfinished answers a sign-out the store could not carry out: a page to
// a browser, the error to anything else. Nobody is sent on.
func (r *router) signOutUnfinished(ctx *azugo.Context) {
	problem := pkerrors.NewProblem("err:upstream:unavailable", pkerrors.WithStatus(fasthttp.StatusServiceUnavailable))
	if !ctx.AcceptsExplicit("text/html") {
		ctx.Error(problem)

		return
	}
	lang := pageLanguage(ctx, "")
	w := signin.For(lang)
	r.renderPage(ctx, fasthttp.StatusServiceUnavailable, signin.Page{Lang: lang, Words: w, Title: w.SignOutUnfinished, Retry: w.TryAgain})
}
