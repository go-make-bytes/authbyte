package routes

import (
	"crypto/subtle"
	"errors"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gmb-lib/go-authbyte/claims"
	pkerrors "github.com/gmb-lib/go-platform-kit/errors"
	"github.com/go-make-bytes/authbyte/identity"
	"github.com/go-make-bytes/authbyte/issuer"
	"github.com/go-make-bytes/authbyte/registry"
	"github.com/go-make-bytes/authbyte/rolebyte"
	"github.com/go-make-bytes/authbyte/routes/response"
	"github.com/go-make-bytes/authbyte/session"
	"github.com/go-make-bytes/authbyte/signin"

	"azugo.io/azugo"
	corehttp "azugo.io/core/http"
	"github.com/valyala/fasthttp"
	"go.uber.org/zap"
	"golang.org/x/net/idna"
)

// An AI app is a sign-in client a person connects to one resource, an MCP server,
// as one of their own assistants [MCP 2026-07-28 basic/authorization]. Its
// sign-in is the person's usual one, then a page where they choose the assistant;
// its token is the person's, with the assistant in the actor chain, the boxes
// both hold that the app asked for, its one resource as the audience, the lowest
// assurance, and no proof-of-possession key, since an AI app holds none. Its
// refresh token is good once, and every refresh asks the register again whether
// the person still has that assistant there. Its sign-in is answered from the
// browser's shared session where that fits, and makes or joins one, ending no
// later than it does; the connection itself is a session of its own, recorded
// under no shared one, so ending either ends nothing of the other.

// assistantTicketPrefix keeps the assistant page's tickets apart from the
// providers' states in the flow store.
const assistantTicketPrefix = "assistant:"

// Scopes an AI app may send besides its boxes, which ask for no box: an ID token
// (never issued to an app) and a refresh token (always issued to one).
const (
	scopeOfflineAccess = "offline_access"
	tokenTypeBearer    = "Bearer"
)

// readAIAppAsk checks what an AI app's authorization request asks beyond any
// other's: its one resource, named once [RFC 8707 §2], and boxes from its row
// only, all of them when it names none.
func readAIAppAsk(app registry.SignInClient, p authParams) ([]string, *authError) {
	resources := url.Values(p)["resource"]
	if len(resources) != 1 || !registry.SameResource(app.Audience, resources[0]) {
		return nil, &authError{"invalid_target", "resource must name the one resource this app may ask for"}
	}

	asked := []string{}
	for _, s := range registry.ParseScopeString(p.get("scope")) {
		if s == scopeOpenID || s == scopeOfflineAccess {
			continue
		}
		if !slices.Contains(app.Scopes, s) {
			return nil, &authError{"invalid_scope", "scope names a box this app may not ask for"}
		}
		if !slices.Contains(asked, s) {
			asked = append(asked, s)
		}
	}
	if len(asked) == 0 {
		asked = append(asked, app.Scopes...)
	}

	return asked, nil
}

// isAssistantTicket reports whether a state is an assistant page's ticket, which
// no provider's or card's return may spend.
func isAssistantTicket(state string) bool {
	return strings.HasPrefix(state, assistantTicketPrefix)
}

// isAIApp reports whether clientID is an enabled AI app.
func (r *router) isAIApp(clientID string) bool {
	_, ok := r.Registry().AIApp(clientID)

	return ok
}

// askAssistant ends an AI app's completed sign-in with the page where the person
// chooses which of their assistants the app works as, in place of the code. The
// sign-in's flow is kept under the page's own ticket, with the session it made.
// binding is the browser's, which the flow is bound to.
func (r *router) askAssistant(ctx *azugo.Context, flow *session.Flow, sid string, sess *session.Session, binding string) {
	ticket := randomToken(24)
	choice := *flow
	choice.SessionID = sid
	if err := r.Session().SaveFlow(ctx, assistantTicketPrefix+ticket, &choice, flowTTL); err != nil {
		ctx.Error(err)

		return
	}

	own, err := r.personsAssistants(ctx, sess.Subject)
	if err != nil {
		r.registerUnavailable(ctx, rolebyte.PersonKey(sess.Subject), err)

		return
	}

	app, _ := r.Registry().AIApp(flow.ClientID)
	r.showAssistantPage(ctx, app, ticket, own, binding, personName(sess), signInAgain(flow.Request), flow.AppRedirectURI)
}

// personsAssistants is the person's own assistants from the register; none when
// no register is wired, since an assistant lives only there.
func (r *router) personsAssistants(ctx *azugo.Context, subject string) ([]rolebyte.Assistant, error) {
	resolver := r.ScopeResolver()
	if resolver == nil {
		return nil, nil
	}

	return resolver.Assistants(ctx, rolebyte.PersonKey(subject))
}

// personName is the name the sign-in carried for the person, or "": never an
// identifier.
func personName(sess *session.Session) string {
	if n := strings.TrimSpace(sess.Name); n != "" {
		return n
	}

	return strings.TrimSpace(sess.GivenName + " " + sess.FamilyName)
}

// signInAgain is the address of the AI app's own request asking for a fresh
// sign-in (prompt=login), which no shared session answers; "" when the request
// is not kept.
func signInAgain(request string) string {
	q, err := url.ParseQuery(request)
	if err != nil || request == "" {
		return ""
	}
	q.Set("prompt", "login")

	return "/authorize?" + q.Encode()
}

// returnHost is the host of the address an application's answer goes to, as the
// page names it: whole, so that no part of a long name is hidden, in lower case,
// with a name outside ASCII in its punycode, and with a port other than the
// scheme's own. It is "" for the person's own computer.
func returnHost(address string) string {
	u, err := url.Parse(address)
	if err != nil || registry.IsLoopback(u.Hostname()) {
		return ""
	}
	host, err := idna.ToASCII(strings.ToLower(u.Hostname()))
	if err != nil {
		host = strings.Trim(strconv.QuoteToASCII(u.Hostname()), `"`)
	}
	// Plain http is loopback alone, so 443 is the one port left unsaid.
	if port := u.Port(); port != "" && (u.Scheme != "https" || port != "443") {
		host = net.JoinHostPort(host, port)
	}

	return host
}

// showAssistantPage answers with the sign-in page listing the person's own
// assistants, each by its name and its workspace; one is still asked, so the
// person sees which. None is the refusal in words, and no code. The page offers
// the way (again) to sign in as somebody else, and says whose sign-in it is where
// the person's name is known. Where the answer goes (returnTo) is not the
// person's own computer, the page names the host.
func (r *router) showAssistantPage(ctx *azugo.Context, app registry.SignInClient, ticket string, own []rolebyte.Assistant, binding, person, again, returnTo string) {
	lang := pageLanguage(ctx, "")
	w := signin.For(lang)
	name := appName(app)

	p := signin.Page{
		Lang:         lang,
		Words:        w,
		Title:        signin.Fill(w.AssistantTitle, map[string]string{"app": name}),
		Operator:     r.operatorLine(w, name),
		OperatorMark: r.operatorMark != nil,
	}
	if again != "" {
		before, after, _ := strings.Cut(w.SignedInAs, "{name}")
		p.Who = &signin.Who{Before: before, Name: person, After: after, Again: again, Link: w.NotYou}
	}
	if host := returnHost(returnTo); host != "" {
		before, after, _ := strings.Cut(w.ReturnsTo, "{host}")
		p.Back = &signin.Back{Before: before, Host: host, After: after}
	}
	if len(own) == 0 {
		p.Notice = &signin.Notice{Text: w.NoAssistant}
		r.renderPage(ctx, fasthttp.StatusForbidden, p)

		return
	}

	p.Lead = signin.Fill(w.AssistantLead, map[string]string{"app": name})
	p.Action = "/authorize/assistant?" + url.Values{"ticket": {ticket}}.Encode()
	p.Token = choiceToken(binding)
	for i, a := range own {
		way := signin.Way{Code: assistantWay(a), Name: a.Name + " · " + a.TenantName}
		if i == 0 {
			way.Hint = signin.Fill(w.AssistantHint, map[string]string{"app": name})
		}
		p.Ways = append(p.Ways, way)
	}

	// The choice's answer redirects to the app's own address, which the form must
	// be allowed to send the browser to.
	back := ""
	if len(app.RedirectURIs) > 0 {
		back = webOrigin(app.RedirectURIs[0])
	}
	targets := []string{}
	for _, u := range app.RedirectURIs {
		if o := webOrigin(u); o != "" && o != back {
			targets = append(targets, o)
		}
	}
	r.renderPage(ctx, fasthttp.StatusOK, p, append([]string{back}, targets...)...)
}

// assistantWay is how the page names an assistant in its form: the tenant where
// it is the person's and its key.
func assistantWay(a rolebyte.Assistant) string {
	return a.TenantID + "/" + a.Key
}

// chooseAssistant takes the person's choice of assistant for an AI app: posted
// from this service's own page, in the browser the sign-in was bound to, with the
// page's token, once. The assistant must be one of the person's own as the
// register answers now; the session then names it, and the app gets its code.
//
// @route /authorize/assistant [post].
func (r *router) chooseAssistant(ctx *azugo.Context) {
	if !r.fromOwnPage(ctx) {
		r.Audit().LoginFailure(ctx, "assistant choice sent from another origin")
		r.cannotStart(ctx, fasthttp.StatusForbidden, corehttp.ForbiddenError{}, "")

		return
	}

	binding := browserBinding(ctx)
	form, ok := postForm(ctx)
	if !ok {
		return
	}
	if binding == "" || subtle.ConstantTimeCompare(form.Peek("csrf"), []byte(choiceToken(binding))) != 1 {
		r.Audit().LoginFailure(ctx, "assistant choice without the page's token")
		r.cannotStart(ctx, fasthttp.StatusForbidden, corehttp.ForbiddenError{}, "")

		return
	}

	ticket := ctx.Query.StringOptional("ticket")
	if ticket == nil || *ticket == "" {
		r.cannotStart(ctx, fasthttp.StatusBadRequest, azugo.ParamRequiredError{Name: "ticket"}, "")

		return
	}
	// Read before the ticket is spent: an outage is no change of the sign-in,
	// and the page can be pressed again once the store answers.
	sharedID, shared, err := r.readShared(ctx)
	if err != nil {
		r.cannotStart(ctx, fasthttp.StatusServiceUnavailable, pkerrors.NewProblem("err:upstream:unavailable",
			pkerrors.WithStatus(fasthttp.StatusServiceUnavailable)), "")

		return
	}
	flow, err := r.Session().ConsumeFlow(ctx, assistantTicketPrefix+*ticket)
	if err != nil || flow.SessionID == "" {
		// Used, expired, or never a page's: the sign-in starts again at the app.
		r.cannotStart(ctx, fasthttp.StatusUnauthorized, corehttp.UnauthorizedError{}, "")

		return
	}
	if !boundHere(ctx, flow.Binding) {
		r.Audit().LoginFailure(ctx, "assistant choice in a browser the sign-in did not start in")
		r.cannotStart(ctx, fasthttp.StatusUnauthorized, corehttp.UnauthorizedError{}, "")

		return
	}
	if !r.isAIApp(flow.ClientID) {
		r.cannotStart(ctx, fasthttp.StatusUnauthorized, corehttp.UnauthorizedError{}, "")

		return
	}

	sess, err := r.Session().LoadSession(ctx, flow.SessionID)
	if err != nil {
		r.cannotStart(ctx, fasthttp.StatusUnauthorized, corehttp.UnauthorizedError{}, "")

		return
	}
	// The browser must still hold the shared session the page was shown under,
	// for the same person: a sign-out, its end or another person's sign-in since
	// ends the attempt.
	if shared == nil || sharedID != flow.SharedID || shared.Subject != sess.Subject {
		r.Audit().LoginFailure(ctx, "assistant choice after the browser's sign-in changed")
		r.cannotStart(ctx, fasthttp.StatusUnauthorized, corehttp.UnauthorizedError{}, "")

		return
	}
	own, err := r.personsAssistants(ctx, sess.Subject)
	if err != nil {
		r.registerUnavailable(ctx, rolebyte.PersonKey(sess.Subject), err)

		return
	}
	way := string(form.Peek("way"))
	i := slices.IndexFunc(own, func(a rolebyte.Assistant) bool { return assistantWay(a) == way })
	if i < 0 {
		r.Audit().LoginFailure(ctx, "assistant choice names no assistant of the person's")
		r.cannotStart(ctx, fasthttp.StatusForbidden, corehttp.ForbiddenError{}, "")

		return
	}

	sess.ClientID = flow.ClientID
	sess.Tenant = own[i].TenantID
	sess.Assistant = own[i].Key
	sess.AppScopes = flow.AppScopes
	if err := r.Session().ReplaceSession(ctx, flow.SessionID, sess); err != nil {
		r.cannotStart(ctx, fasthttp.StatusUnauthorized, corehttp.UnauthorizedError{}, "")

		return
	}

	code := randomToken(24)
	if err := r.Session().SaveAppCode(ctx, code, &session.AppCode{
		SessionID:           flow.SessionID,
		CodeChallenge:       flow.CodeChallenge,
		CodeChallengeMethod: flow.CodeChallengeMethod,
		ClientID:            flow.ClientID,
		RedirectURI:         flow.AppRedirectURI,
		Tenant:              own[i].TenantID,
		Assistant:           own[i].Key,
		AppScopes:           flow.AppScopes,
	}, appCodeTTL); err != nil {
		ctx.Error(err)

		return
	}

	ctx.StatusCode(fasthttp.StatusSeeOther)
	ctx.RedirectUnsafe(appendCodeState(flow.AppRedirectURI, r.issuerID(), code, flow.SPAState))
}

// oauthError answers a token request with an OAuth error [RFC 6749 §5.2]: the
// code alone, no description, kept by no cache.
func oauthError(ctx *azugo.Context, status int, code string) {
	noStore(ctx)
	ctx.StatusCode(status)
	ctx.JSON(map[string]string{"error": code})
}

// grantForApp answers an AI app at the token endpoint: the code exchange or a
// refresh, with no proof-of-possession key, which an AI app holds none of.
func (r *router) grantForApp(ctx *azugo.Context, grant string, app registry.SignInClient) {
	if _, ok := r.authenticateSignIn(ctx, app.ClientID); !ok {
		return
	}
	// Named again at the token endpoint, it must be the app's one resource
	// [RFC 8707 §2.2]; a refresh may leave it out.
	resources := ctx.Request().PostArgs().PeekMulti("resource")
	if len(resources) > 1 || (len(resources) == 1 && !registry.SameResource(app.Audience, string(resources[0]))) ||
		(len(resources) == 0 && grant == "authorization_code") {
		refusing(ctx, reasonResource)
		oauthError(ctx, fasthttp.StatusBadRequest, "invalid_target")

		return
	}

	if grant == "authorization_code" {
		r.appCodeExchange(ctx, app)

		return
	}
	r.appRefresh(ctx, app)
}

// appCodeExchange exchanges an AI app's code, with its PKCE verifier, for the
// app's first token and its refresh token.
func (r *router) appCodeExchange(ctx *azugo.Context, app registry.SignInClient) {
	form := ctx.Request().PostArgs()
	code, verifier, redirectURI := string(form.Peek("code")), string(form.Peek("code_verifier")), string(form.Peek("redirect_uri"))
	if code == "" || verifier == "" || redirectURI == "" {
		oauthError(ctx, fasthttp.StatusBadRequest, "invalid_request")

		return
	}

	appCode, err := r.Session().ConsumeAppCode(ctx, code)
	if err != nil {
		if !errors.Is(err, session.ErrNotFound) {
			storeRefusal(ctx, err)

			return
		}
		refusing(ctx, reasonUnknownCode)
		oauthError(ctx, fasthttp.StatusBadRequest, "invalid_grant")

		return
	}
	wrong := ""
	switch {
	case appCode.ClientID != app.ClientID:
		wrong = reasonOtherClient
	case appCode.RedirectURI != redirectURI:
		wrong = reasonRedirect
	case appCode.Assistant == "":
		wrong = reasonAssistant
	case !verifyPKCE(verifier, appCode.CodeChallenge, appCode.CodeChallengeMethod):
		wrong = reasonVerifier
	}
	if wrong != "" {
		refusing(ctx, wrong)
		oauthError(ctx, fasthttp.StatusBadRequest, "invalid_grant")

		return
	}

	sess, err := r.Session().LoadSession(ctx, appCode.SessionID)
	if err != nil && !errors.Is(err, session.ErrNotFound) {
		storeRefusal(ctx, err)

		return
	}
	if err != nil || sess.Assistant != appCode.Assistant || sess.ClientID != app.ClientID {
		refusing(ctx, reasonSessionEnded)
		oauthError(ctx, fasthttp.StatusBadRequest, "invalid_grant")

		return
	}

	scopes, ok := r.connectionScopes(ctx, app, appCode.SessionID, sess)
	if !ok {
		return
	}

	refresh := randomToken(refreshTokenBytes)
	sess.RefreshKey = refreshKey(refresh)
	// The connection is made now, when the app first holds its tokens: it gets
	// its public name, and its assistant's index lists it until its end.
	sess.SID = randomToken(24)
	sess.ConnectedAt = clock().UTC().Truncate(time.Second)
	if err := r.Session().SaveRefresh(ctx, sess.RefreshKey, &session.RefreshGrant{
		SessionID: appCode.SessionID,
		ClientID:  app.ClientID,
	}, sess.ExpiresAt); err != nil {
		refusing(ctx, lookupReason(err, reasonSessionEnded))
		storeRefusal(ctx, err)

		return
	}
	if err := r.Session().ReplaceSession(ctx, appCode.SessionID, sess); err != nil {
		refusing(ctx, lookupReason(err, reasonSessionEnded))
		storeRefusal(ctx, err)

		return
	}
	if err := r.Session().AddConnection(ctx, sess.Tenant, sess.Assistant,
		session.Connection{ID: sess.SID, SessionID: appCode.SessionID}, sess.ExpiresAt); err != nil {
		refusing(ctx, lookupReason(err, reasonSessionEnded))
		storeRefusal(ctx, err)

		return
	}

	minted, ok := r.mintAppToken(ctx, app, sess, scopes)
	if !ok {
		return
	}
	r.answerAppToken(ctx, app, sess, scopes, minted, refresh)
}

// appRefresh renews an AI app's connection: its refresh token is good once, and
// one used again ends the connection [MCP 2026-07-28
// basic/authorization/security-considerations#token-theft]; the person must
// still have the assistant there, or the connection ends too.
func (r *router) appRefresh(ctx *azugo.Context, app registry.SignInClient) {
	token := string(ctx.Request().PostArgs().Peek("refresh_token"))
	if token == "" {
		refusing(ctx, reasonRequest)
		oauthError(ctx, fasthttp.StatusBadRequest, "invalid_request")

		return
	}

	key := refreshKey(token)
	grant, err := r.Session().LoadRefresh(ctx, key)
	if err != nil {
		if !errors.Is(err, session.ErrNotFound) {
			refusing(ctx, reasonStore)
			storeRefusal(ctx, err)

			return
		}
		refusing(ctx, reasonUnknownToken)
		oauthError(ctx, fasthttp.StatusBadRequest, "invalid_grant")

		return
	}
	if grant.ClientID != app.ClientID {
		refusing(ctx, reasonOtherClient)
		oauthError(ctx, fasthttp.StatusBadRequest, "invalid_grant")

		return
	}

	sess, err := r.Session().LoadSession(ctx, grant.SessionID)
	if err != nil {
		if !errors.Is(err, session.ErrNotFound) {
			refusing(ctx, reasonStore)
			storeRefusal(ctx, err)

			return
		}
		// The connection has ended; its grant outlived it.
		_ = r.Session().DeleteRefresh(ctx, key)
		refusing(ctx, reasonSessionEnded)
		oauthError(ctx, fasthttp.StatusBadRequest, "invalid_grant")

		return
	}
	if grant.Rotated {
		refusing(ctx, reasonReused)
		r.reusedRefresh(ctx, grant.SessionID, sess, key)

		return
	}

	// The register first: one that cannot answer leaves the token as it was.
	scopes, ok := r.connectionScopes(ctx, app, grant.SessionID, sess, key)
	if !ok {
		return
	}

	// Whatever can fail comes before the token is spent, so that a renewal the
	// app is told to try again still has its token: the access token is made and
	// the next grant kept, which nobody holds yet.
	minted, ok := r.mintAppToken(ctx, app, sess, scopes)
	if !ok {
		return
	}
	next := randomToken(refreshTokenBytes)
	nextKey := refreshKey(next)
	if err := r.Session().SaveRefresh(ctx, nextKey, &session.RefreshGrant{
		SessionID: grant.SessionID,
		ClientID:  app.ClientID,
	}, sess.ExpiresAt); err != nil {
		refusing(ctx, reasonStore)
		storeRefusal(ctx, err)

		return
	}

	// The one step that spends the token: marking it used, on condition that it
	// is still kept, answers what it was before. Of two refreshes with it at once,
	// one marks it first and the other finds it used, which ends the connection,
	// so a token raced by its thief never forks into two live chains. A reply
	// lost here leaves the token used: taking the mark back could revive a token
	// another request has spent.
	prior, err := r.Session().RotateRefresh(ctx, key, &session.RefreshGrant{
		SessionID: grant.SessionID,
		ClientID:  app.ClientID,
		Rotated:   true,
	})
	if err != nil {
		if !errors.Is(err, session.ErrNotFound) {
			refusing(ctx, reasonStore)
			storeRefusal(ctx, err)

			return
		}
		refusing(ctx, reasonReused)
		oauthError(ctx, fasthttp.StatusBadRequest, "invalid_grant")

		return
	}
	if prior.Rotated || prior.SessionID != grant.SessionID {
		refusing(ctx, reasonReused)
		r.reusedRefresh(ctx, grant.SessionID, sess, key)

		return
	}

	// Past that step nothing refuses the app a connection that still stands. The
	// session's note of its current grant only serves to remove it when the
	// connection ends, and a grant without its session renews nothing.
	sess.RefreshKey = nextKey
	if err := r.Session().ReplaceSession(ctx, grant.SessionID, sess); err != nil {
		if errors.Is(err, session.ErrNotFound) {
			refusing(ctx, reasonSessionEnded)
			oauthError(ctx, fasthttp.StatusBadRequest, "invalid_grant")

			return
		}
		ctx.Log().Warn("a renewed connection's session does not name its new refresh grant", zap.Error(err))
	}

	r.answerAppToken(ctx, app, sess, scopes, minted, next)
}

// reusedRefresh answers a refresh token presented after it was used: the
// connection ends, and the app hears invalid_grant.
func (r *router) reusedRefresh(ctx *azugo.Context, sid string, sess *session.Session, key string) {
	r.Audit().LoginFailure(ctx, "an AI app's refresh token used a second time; the connection is ended")
	if r.endConnection(ctx, sid, sess, key) {
		oauthError(ctx, fasthttp.StatusBadRequest, "invalid_grant")
	}
}

// connectionScopes asks the register whether the person still has the
// connection's assistant in its tenant, and answers the boxes the app asked for
// that both hold there now. An assistant gone, given to another person, or a
// person gone from the tenant ends the connection, and the app hears
// invalid_grant; a register that cannot answer refuses the issue and ends
// nothing. ok is false when the answer is already written.
func (r *router) connectionScopes(ctx *azugo.Context, app registry.SignInClient, sid string, sess *session.Session, keys ...string) ([]string, bool) {
	own, err := r.personsAssistants(ctx, sess.Subject)
	if err != nil {
		refusing(ctx, reasonRegister)
		r.registerUnavailable(ctx, rolebyte.PersonKey(sess.Subject), err)

		return nil, false
	}
	i := slices.IndexFunc(own, func(a rolebyte.Assistant) bool {
		return a.TenantID == sess.Tenant && a.Key == sess.Assistant
	})
	if i < 0 || sess.Assistant == "" {
		refusing(ctx, reasonAssistant)
		if r.endConnection(ctx, sid, sess, keys...) {
			oauthError(ctx, fasthttp.StatusBadRequest, "invalid_grant")
		}

		return nil, false
	}

	// What the app asked for, as its row allows it now, that both hold now.
	return intersectScopes(intersectScopes(sess.AppScopes, app.Scopes), own[i].Scopes), true
}

// endConnection ends an AI app's connection: its session and every refresh grant
// named, and nothing else. ok is false when the store could not delete them,
// and the answer, 503, is then written: the app tries again, and the connection
// is ended then, rather than said ended while it goes on.
func (r *router) endConnection(ctx *azugo.Context, sid string, sess *session.Session, keys ...string) bool {
	if err := r.Session().DeleteSession(ctx, sid); err != nil && !errors.Is(err, session.ErrNotFound) {
		refusing(ctx, reasonStore)
		storeRefusal(ctx, err)

		return false
	}
	for _, k := range append([]string{sess.RefreshKey}, keys...) {
		if k == "" {
			continue
		}
		if err := r.Session().DeleteRefresh(ctx, k); err != nil && !errors.Is(err, session.ErrNotFound) {
			refusing(ctx, reasonStore)
			storeRefusal(ctx, err)

			return false
		}
	}
	// Out of its assistant's index too. The session is gone, so a failure here
	// leaves only a name that leads nowhere: a list skips it and drops it.
	if sess.SID != "" {
		if err := r.Session().RemoveConnection(ctx, sess.Tenant, sess.Assistant,
			session.Connection{ID: sess.SID, SessionID: sid}); err != nil {
			ctx.Log().Warn("an ended connection stays in its assistant's index: " + err.Error())
		}
	}
	r.Audit().SessionEnded(ctx, sess.Subject, identity.LoginAssistant)

	return true
}

// appConnectionLive reports whether an AI app's token, presented at an exchange
// by client, belongs to a connection still live: the one its sid names, in its
// assistant's index, its session there and still the token's person's, app's
// and assistant's. A connection signed out or ended is refused at once, though
// the token has not expired. A live one is marked used, at most once a minute.
// ok is false when the answer is already written.
func (r *router) appConnectionLive(ctx *azugo.Context, client string, subject *claims.Claims, connection string) bool {
	// Refused as an unusable subject token is, with its own code, so the app's
	// server can tell the app to sign in again rather than to try again later.
	refuse := func(reason string) bool {
		refusing(ctx, reasonConnection)
		r.Audit().DelegationRefused(ctx, client, subject.Subject, reason)
		ctx.Error(pkerrors.NewProblem("err:connection:ended", pkerrors.WithStatus(fasthttp.StatusUnauthorized),
			pkerrors.WithTitle("The AI app's connection has ended; it must sign in again")))

		return false
	}

	if !r.isAIApp(subject.ClientID) {
		return refuse("the AI app is no longer enabled")
	}
	assistant := ""
	if subject.Act != nil {
		assistant = subject.Act.Subject
	}
	if connection == "" || assistant == "" || subject.Tenant == "" {
		return refuse("an AI app's token names no connection")
	}

	found, sess, ok := r.findConnection(ctx, subject.Tenant, assistant, connection)
	if !ok {
		return false
	}
	if found == "" || sess.Subject != subject.Subject || sess.ClientID != subject.ClientID {
		return refuse("the AI app's connection has ended")
	}

	if now := clock().UTC(); now.Sub(sess.LastUsed) >= time.Minute {
		sess.LastUsed = now.Truncate(time.Second)
		if err := r.Session().ReplaceSession(ctx, found, sess); err != nil {
			if errors.Is(err, session.ErrNotFound) {
				return refuse("the AI app's connection has ended")
			}
			storeRefusal(ctx, err)

			return false
		}
	}

	return true
}

// findConnection answers the session key and session of the connection named
// connection in an assistant's index in tenant: "" when there is none live. A
// name whose session has ended is dropped from the index on the way. ok is false
// when the store could not answer, and the answer, 503, is then written.
func (r *router) findConnection(ctx *azugo.Context, tenant, assistant, connection string) (string, *session.Session, bool) {
	conns, err := r.Session().Connections(ctx, tenant, assistant)
	if err != nil {
		storeRefusal(ctx, err)

		return "", nil, false
	}
	for _, c := range conns {
		if c.ID != connection {
			continue
		}
		sess, err := r.Session().LoadSession(ctx, c.SessionID)
		if errors.Is(err, session.ErrNotFound) {
			_ = r.Session().RemoveConnection(ctx, tenant, assistant, c)

			return "", nil, true
		}
		if err != nil {
			storeRefusal(ctx, err)

			return "", nil, false
		}
		if sess.Assistant != assistant || sess.Tenant != tenant || sess.SID != connection {
			return "", nil, true
		}

		return c.SessionID, sess, true
	}

	return "", nil, true
}

// mintAppToken mints an AI app's token: the person's, through the assistant, for
// the app's one resource, with the lowest assurance. ok is false when it could
// not, and the answer is then written.
func (r *router) mintAppToken(ctx *azugo.Context, app registry.SignInClient, sess *session.Session, scopes []string) (*response.Token, bool) {
	tok, exp, err := r.Issuer().IssueApp(issuer.AppTokenInput{
		Subject:     sess.Subject,
		Audience:    app.Audience,
		ClientID:    app.ClientID,
		Scopes:      scopes,
		Tenant:      sess.Tenant,
		Assistant:   sess.Assistant,
		LoA:         identity.LoALow,
		LoginMethod: identity.LoginAssistant,
		Connection:  sess.SID,
		TTL:         r.Config().AppTokenTTL,
	})
	if err != nil {
		ctx.Error(err)

		return nil, false
	}

	return &response.Token{
		AccessToken: tok,
		TokenType:   tokenTypeBearer,
		ExpiresIn:   exp,
		Scope:       nonEmptyScope(scopes),
	}, true
}

// answerAppToken answers an AI app the token minted for it, with its refresh
// token, and records the issue.
func (r *router) answerAppToken(ctx *azugo.Context, app registry.SignInClient, sess *session.Session, scopes []string, minted *response.Token, refresh string) {
	r.Audit().UserTokenIssued(ctx, sess.Subject, identity.LoALow, identity.LoginAssistant, app.Audience, scopes)

	minted.RefreshToken = refresh
	ctx.JSON(minted)
}

// nonEmptyScope is an AI app's answered scope: its boxes joined, or absent
// when it holds none, as that answer has always been.
func nonEmptyScope(scopes []string) *string {
	if len(scopes) == 0 {
		return nil
	}
	s := strings.Join(scopes, " ")

	return &s
}

// revokeApp ends an AI app's connection at its own request [RFC 7009]: the app
// presents a refresh token of the connection and its client id, and no key, which
// it holds none of. Only that connection ends.
func (r *router) revokeApp(ctx *azugo.Context, app registry.SignInClient, token string) {
	key := refreshKey(token)
	grant, err := r.Session().LoadRefresh(ctx, key)
	if errors.Is(err, session.ErrNotFound) {
		ctx.StatusCode(fasthttp.StatusOK)

		return
	}
	if err != nil {
		storeRefusal(ctx, err)

		return
	}
	if grant.ClientID != app.ClientID {
		ctx.Error(corehttp.UnauthorizedError{})

		return
	}

	sess, err := r.Session().LoadSession(ctx, grant.SessionID)
	if errors.Is(err, session.ErrNotFound) {
		// The session has ended already; the grant outlived it.
		if err := r.Session().DeleteRefresh(ctx, key); err != nil {
			storeRefusal(ctx, err)

			return
		}
		ctx.StatusCode(fasthttp.StatusOK)

		return
	}
	if err != nil {
		storeRefusal(ctx, err)

		return
	}
	if r.endConnection(ctx, grant.SessionID, sess, key) {
		ctx.StatusCode(fasthttp.StatusOK)
	}
}

// narrowForAssistant keeps, of an exchange's scopes, the boxes the subject token
// carries and the levels named. A token made for an AI app's person through an
// assistant carries what both may do, in boxes; a token exchanged from it carries
// no box beyond them, whatever the exchanging client's grant allows, at every hop,
// so a service along the chain never sees a box the assistant was not given. A
// level (`group:level`) is the exchanging client's own grant, and passes only
// where its grant toward the audience names it for an assistant's chain: a
// service's working level, such as naming people, is named, while a level of
// authority never reaches an assistant by default. A level the subject token
// carries is not enough, since it was named toward another audience.
func narrowForAssistant(scopes []string, subjectScope string, named []string) []string {
	held := registry.ParseScopeString(subjectScope)
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if registry.IsLevel(s) && slices.Contains(named, s) || registry.IsBox(s) && slices.Contains(held, s) {
			out = append(out, s)
		}
	}

	return out
}
