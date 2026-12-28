package routes

import (
	"errors"
	"slices"
	"strings"

	"github.com/gmb-lib/go-authbyte/claims"
	pkerrors "github.com/gmb-lib/go-platform-kit/errors"
	"github.com/go-make-bytes/authbyte/identity"
	"github.com/go-make-bytes/authbyte/issuer"
	"github.com/go-make-bytes/authbyte/registry"
	"github.com/go-make-bytes/authbyte/rolebyte"
	"github.com/go-make-bytes/authbyte/routes/response"
	"github.com/go-make-bytes/authbyte/session"

	"azugo.io/azugo"
	corehttp "azugo.io/core/http"
	"github.com/valyala/fasthttp"
	"go.uber.org/zap"
)

// issueMoment is why a user token is being issued: a sign-in, where an
// authorization code is exchanged right after the person authenticated, or a
// refresh within a session they already hold.
type issueMoment int

const (
	atSignIn issueMoment = iota
	atRefresh
)

// membershipOutcome is what a user token is minted with: the scopes and the
// tenant of the membership chosen for it — or, when the person belongs to
// several organisations and none was named, no scopes, no tenant and the list
// they may choose from.
type membershipOutcome struct {
	scopes  []string
	tenant  string
	choices []string
	// listed is every membership the register answered, in its order, when it
	// answered more than one; empty otherwise.
	listed []rolebyte.Membership
}

// membershipList is the answer's `memberships`: the organisations of a person
// in several, each with its name. Nil for anyone else.
func (o membershipOutcome) membershipList() []response.Membership {
	if len(o.listed) == 0 {
		return nil
	}

	out := make([]response.Membership, 0, len(o.listed))
	for _, m := range o.listed {
		out = append(out, response.Membership{Tenant: m.TenantID, Name: m.TenantName})
	}

	return out
}

// userScopes answers what a user token should carry. The public client the
// token is issued to decides whether the register is asked at all: a client
// registered without a membership requirement (a public portal) keeps its
// people on its own baseline scopes with no tenant; a client that
// requires one has the person resolved from the register at EVERY issue (first
// issue and refresh alike, so a revoked membership dies at the next refresh) —
// no membership is refused, one is minted, several are the person's to choose
// from (tenantHint names their choice; it is checked, never trusted). Only a
// sign-in may admit a person through their organisation's directory. Any
// resolution failure fails the issuance closed: an error is written and ok is
// false — a token with guessed or empty-by-error scopes is never minted.
func (r *router) userScopes(ctx *azugo.Context, sess *session.Session, clientID, tenantHint string, moment issueMoment) (membershipOutcome, bool) {
	resolver := r.ScopeResolver()
	if resolver == nil || !r.Registry().MembershipRequired(clientID, resolver != nil) {
		// Its people get the client's own baseline, whatever product it is.
		client, _ := r.Registry().SignInClient(clientID)

		return membershipOutcome{scopes: client.BaselineScopes}, true
	}

	// The register key of a person is their platform subject, typed — the
	// session always has one, whatever login method produced it.
	key := rolebyte.PersonKey(sess.Subject)
	memberships, err := resolver.Memberships(ctx, key, registerCompany(tenantHint))
	if err != nil {
		return r.registerUnavailable(ctx, key, err)
	}

	// A person who has just signed in through an organisation's own directory
	// and holds no membership yet is offered to the register's admission door:
	// the tenant that attached that issuer as its directory admits them as a
	// member with no grants, and they are asked about again. Somebody the
	// provider calls a guest in that directory is not offered — a tenant
	// attached its own people, not its visitors — and is refused below like any
	// other stranger. A refresh is never offered either: nobody authenticated
	// just now, so a session that resolves to nothing — its person removed, or
	// a register that no longer holds them — is refused, not admitted again.
	if len(memberships) == 0 && moment == atSignIn && sess.DirectoryIssuer != "" && !sess.DirectoryGuest {
		admitted, err := resolver.Admit(ctx, key, rolebyte.DirectoryLogin{
			Issuer:      sess.DirectoryIssuer,
			DisplayName: sess.DisplayName(),
		})
		if err != nil {
			return r.registerUnavailable(ctx, key, err)
		}
		if admitted {
			if memberships, err = resolver.Memberships(ctx, key, registerCompany(tenantHint)); err != nil {
				return r.registerUnavailable(ctx, key, err)
			}
		}
	}

	var listed []rolebyte.Membership
	if len(memberships) > 1 {
		listed = memberships
	}

	chosen, choices := chooseMembership(memberships, tenantHint)
	switch {
	case len(memberships) == 0, chosen == nil && tenantHint != "":
		// Login is not access: the person authenticated, but no membership —
		// or none in the organisation they named — grants them anything here.
		refusing(ctx, reasonMembership)
		ctx.Error(pkerrors.NewProblem("err:membership:notMember",
			pkerrors.WithStatus(fasthttp.StatusForbidden),
			pkerrors.WithPublicDetail("this account has no membership here")))

		return membershipOutcome{}, false
	case chosen == nil:
		// Several organisations and none named: the choice is the person's.
		// The token carries no tenant and no scopes until they make it.
		return membershipOutcome{choices: choices, listed: listed}, true
	}

	// The scopes that count only on a high sign-in go to a client that is set to
	// carry them, never to one that is not.
	client, _ := r.Registry().SignInClient(clientID)
	scopes, dropped := withHighScopes(chosen, sess.LoA, client.HighScopes)
	warnDroppedScopes(ctx, chosen.TenantID, dropped)

	return membershipOutcome{scopes: scopes, tenant: chosen.TenantID, listed: listed}, true
}

// withHighScopes answers the scopes a person's token carries from the chosen
// membership: its scopes, and — only when the session's assurance level is
// exactly high and the client the token is issued to is set to carry them
// (highAllowed) — its high-only scopes after them, skipping any already present.
// Any other level, including an empty or unknown one, adds nothing. The level is
// the one the session holds at this issue, so every refresh decides again from
// the register's current answer. Each scope is held to a shape first; dropped
// counts those left out.
func withHighScopes(m *rolebyte.Membership, loa string, highAllowed bool) (scopes []string, dropped int) {
	scopes, dropped = shapedScopes(m.Scopes)
	if loa != identity.LoAHigh || !highAllowed || len(m.HighScopes) == 0 {
		return scopes, dropped
	}

	high, n := shapedScopes(m.HighScopes)
	for _, s := range high {
		if !slices.Contains(scopes, s) {
			scopes = append(scopes, s)
		}
	}

	return scopes, dropped + n
}

// shapedScopes keeps the scopes that are a box or a level and counts the rest.
// A token's scopes are one string split on white space where it is read, so a
// scope that held white space — a no-break space as well as an ASCII one — would
// be read as two; the register's answer is held to the same shape as a registry
// document before anything is minted from it.
func shapedScopes(in []string) (kept []string, dropped int) {
	if in != nil {
		kept = make([]string, 0, len(in)) // an empty list stays empty, not absent
	}
	for _, s := range in {
		if !registry.IsBox(s) && !registry.IsLevel(s) {
			dropped++

			continue
		}
		kept = append(kept, s)
	}

	return kept, dropped
}

const leftOutScopesMessage = "a token exchange asked scopes outside the client's grant toward the audience; they are not issued"

// namedLeftOutScopes bounds how many scopes left out of an exchange one warning
// names, and maxNamedScopeLen how long a named one may be: the names come from
// the client's request.
const (
	namedLeftOutScopes = 20
	maxNamedScopeLen   = 200
)

// namable reports whether a scope the request named may be written into a log
// line as it is: a box's or a level's shape, not over the length bound, and
// only printable ASCII, so no control, invisible or direction-changing
// character can make a log viewer show something other than what it holds.
func namable(s string) bool {
	if len(s) > maxNamedScopeLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}

	return registry.IsBox(s) || registry.IsLevel(s)
}

// warnLeftOutScopes logs, once per exchange, the scopes it asked that the
// client's grant toward the audience lacks, so a deployment's missing registry
// line can be found. It names the client, the audience and each scope of a
// box's or a level's shape, up to a bound, and counts the rest; it never names
// the person the exchange is for.
func warnLeftOutScopes(ctx *azugo.Context, clientID, audience string, left []string) {
	if len(left) == 0 {
		return
	}

	named := make([]string, 0, min(len(left), namedLeftOutScopes))
	unnamed := 0
	for _, s := range left {
		if len(named) < namedLeftOutScopes && namable(s) {
			named = append(named, s)

			continue
		}
		unnamed++
	}

	ctx.Log().Warn(leftOutScopesMessage,
		zap.String("client", clientID), zap.String("audience", audience),
		zap.Strings("scopes", named), zap.Int("unnamed", unnamed))
}

// warnDroppedScopes logs, once, that the register answered scopes of no valid
// shape for a tenant. It names the tenant and the count, never the scopes.
func warnDroppedScopes(ctx *azugo.Context, tenant string, dropped int) {
	if dropped == 0 {
		return
	}

	ctx.Log().Warn("the register answered scopes that are neither a box nor a level; left out of the token",
		zap.String("tenant", tenant), zap.Int("dropped", dropped))
}

// registerUnavailable fails a token issue closed when the register is
// unreachable or answered garbage. The outbound helper surfaces no downstream
// body, so this is a produced upstream failure, not a relay — an empty-scope or
// guessed-scope token is never minted.
// An answer about another subject than the one asked about is also a security
// event.
func (r *router) registerUnavailable(ctx *azugo.Context, asked string, err error) (membershipOutcome, bool) {
	refusing(ctx, reasonRegister)
	ctx.Log().Warn("membership resolve failed — refusing token issue: " + err.Error())
	if errors.Is(err, rolebyte.ErrAnswerForAnotherSubject) {
		r.Audit().SignInAnsweredForAnother(ctx, asked)
	}
	ctx.Error(pkerrors.NewProblem("err:upstream:unavailable",
		pkerrors.WithStatus(fasthttp.StatusBadGateway)))

	return membershipOutcome{}, false
}

// noCompany is a well-formed organisation id that no organisation has. The
// register dates a sign-in in the organisation it is told of, or in a person's
// only one when told of none: naming this one dates nothing.
const noCompany = "00000000000000000000000000"

// registerCompany is the organisation the register is told a token is being
// issued for: the one named, or none where none is. A name of another shape
// than an organisation id matches no membership and the register would refuse
// it, so noCompany stands for it; chooseMembership still compares the name as
// given.
func registerCompany(named string) string {
	if named == "" || personIDPattern.MatchString(named) {
		return named
	}

	return noCompany
}

// chooseMembership picks the membership a token is minted for: the named one
// when a tenant was named (nil when the subject holds no membership there),
// the only one when there is exactly one, and none — with the organisations
// to choose from — when there are several. Never a guess: minting one
// organisation's roles while acting in another would be a privilege leak.
func chooseMembership(ms []rolebyte.Membership, hint string) (*rolebyte.Membership, []string) {
	if hint != "" {
		for i := range ms {
			if ms[i].TenantID == hint {
				return &ms[i], nil
			}
		}

		return nil, nil
	}

	if len(ms) == 1 {
		return &ms[0], nil
	}

	choices := make([]string, 0, len(ms))
	for _, m := range ms {
		choices = append(choices, m.TenantID)
	}

	return nil, choices
}

// intersectScopes keeps the scopes present in both lists, in the order of the
// first — what a service account may receive is what its registry grant allows
// AND its membership grants.
func intersectScopes(allowed, granted []string) []string {
	set := make(map[string]struct{}, len(granted))
	for _, s := range granted {
		set[s] = struct{}{}
	}

	out := make([]string, 0, len(allowed))
	for _, s := range allowed {
		if _, ok := set[s]; ok {
			out = append(out, s)
		}
	}

	return out
}

// tokenTypeDPoP is the token_type for sender-constrained tokens.
const tokenTypeDPoP = "DPoP"

// RFC 8693 token-exchange grant + the access-token type URI it operates on.
const (
	grantTokenExchange   = "urn:ietf:params:oauth:grant-type:token-exchange"
	tokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"
)

// token is the OAuth2 token endpoint. It dispatches on grant_type and always
// requires a valid DPoP proof (with server nonce).
//
// @route /token [post].
func (r *router) token(ctx *azugo.Context) {
	// Every answer here may carry a token: none may be stored by a cache on the
	// way ([RFC 6749 §5.1], [OIDC Core §3.1.3.3]).
	noStore(ctx)

	grant, err := ctx.Form.String("grant_type")
	defer r.logRefusedToken(ctx, grant)
	if err != nil {
		ctx.Error(err)

		return
	}

	// Checked before anything the request names is used.
	if name, twice := formParams(ctx).repeated(); twice {
		r.refuseRepeated(ctx, name)

		return
	}

	// An AI app holds no proof-of-possession key: its code exchange and its
	// refreshes are answered without one, and its tokens are bound to none.
	if grant == "authorization_code" || grant == "refresh_token" {
		id, idErr := ctx.Form.StringOptional("client_id")
		if idErr != nil {
			ctx.Error(idErr)

			return
		}

		if id != nil {
			if app, ok := r.Registry().AIApp(*id); ok {
				r.grantForApp(ctx, grant, app)

				return
			}
		}
	}

	// Every other issuance hop is DPoP-bound; the proof carries no access token.
	thumbprint, ok := r.verifyEndpointDPoP(ctx, "")
	if !ok {
		// An unanswering proof store has already named itself.
		if ctx.UserValue(refusalKey) == nil {
			refusing(ctx, reasonProof)
		}

		return
	}

	switch grant {
	case "authorization_code":
		r.grantAuthorizationCode(ctx, thumbprint)
	case "client_credentials":
		r.grantClientCredentials(ctx, thumbprint)
	case "refresh_token":
		r.grantRefreshToken(ctx, thumbprint)
	case grantTokenExchange:
		r.grantTokenExchange(ctx, thumbprint)
	default:
		refusing(ctx, reasonGrantType)
		ctx.Error(azugo.ParamInvalidError{Name: "grant_type", Tag: "oneof=authorization_code client_credentials refresh_token " + grantTokenExchange})
	}
}

// tokenParams are the parameters the token endpoint reads.
var tokenParams = []string{
	"grant_type", "client_id", "client_secret", "code", "code_verifier", "redirect_uri", "refresh_token",
	"audience", "scope", "tenant", "subject_token", "subject_token_type",
}

// refuseRepeated answers a token request that gives the parameter name more
// than once, in the words its client reads: an AI app is told invalid_request.
func (r *router) refuseRepeated(ctx *azugo.Context, name string) {
	refusing(ctx, reasonRequest)
	if id, err := ctx.Form.StringOptional("client_id"); err == nil && id != nil {
		if _, ok := r.Registry().AIApp(*id); ok {
			oauthError(ctx, fasthttp.StatusBadRequest, "invalid_request")

			return
		}
	}
	// Any other name is the caller's own text, of any size: it is neither
	// answered back nor logged.
	if !slices.Contains(tokenParams, name) {
		name = "parameter"
	}
	ctx.Error(azugo.ParamInvalidError{Name: name, Tag: "once"})
}

// grantAuthorizationCode exchanges an application authorization code (+ PKCE
// verifier) for a DPoP-bound user token.
func (r *router) grantAuthorizationCode(ctx *azugo.Context, thumbprint string) {
	code, err := ctx.Form.String("code")
	if err != nil {
		ctx.Error(err)

		return
	}

	verifier, err := ctx.Form.String("code_verifier")
	if err != nil {
		ctx.Error(err)

		return
	}

	clientID, err := ctx.Form.String("client_id")
	if err != nil {
		ctx.Error(err)

		return
	}

	redirectURI, err := ctx.Form.String("redirect_uri")
	if err != nil {
		ctx.Error(err)

		return
	}

	// The client proves itself before the code is spent, so a caller holding a
	// stolen code but not the client's secret cannot use it up.
	signIn, ok := r.authenticateSignIn(ctx, clientID)
	if !ok {
		return
	}

	// A store that cannot answer is 503, as at a renewal: it says nothing about
	// the code. The code may or may not have been taken by then, so a second try
	// is answered as for any code: with its token, or 401. The answer is the same
	// whether the code exists or not.
	appCode, err := r.Session().ConsumeAppCode(ctx, code)
	if err != nil {
		refusing(ctx, lookupReason(err, reasonUnknownCode))
		storeRefusal(ctx, err)

		return
	}

	// The code is spent, whatever is answered from here on: a 503 below means
	// signing in again, not presenting this code again. A redeem refused from here on ends the session made for
	// it, and leaves the app's earlier session recorded and working.
	redeemedOK := false
	defer func() {
		if !redeemedOK {
			_, _ = r.endAppSession(ctx, appCode.SessionID)
		}
	}()

	// Echo-check: client_id and redirect_uri must match what was registered at
	// authorization time ([RFC 6749 §4.1.3]).
	if appCode.ClientID != clientID {
		refusing(ctx, reasonOtherClient)
		ctx.Error(corehttp.UnauthorizedError{})

		return
	}
	if appCode.RedirectURI != redirectURI {
		refusing(ctx, reasonRedirect)
		ctx.Error(corehttp.UnauthorizedError{})

		return
	}

	if !verifyPKCE(verifier, appCode.CodeChallenge, appCode.CodeChallengeMethod) {
		refusing(ctx, reasonVerifier)
		ctx.Error(corehttp.UnauthorizedError{})

		return
	}

	sess, err := r.Session().LoadSession(ctx, appCode.SessionID)
	if err != nil {
		refusing(ctx, lookupReason(err, reasonSessionEnded))
		storeRefusal(ctx, err)

		return
	}

	// The organisation named when the login began, if any.
	outcome, ok := r.userScopes(ctx, sess, clientID, appCode.Tenant, atSignIn)
	if !ok {
		return
	}

	// Bind the session to the SPA's DPoP key so refreshes stay
	// sender-constrained, and record the client and the membership the
	// session's tokens are minted for, so a refresh re-resolves the same.
	sess.Thumbprint = thumbprint
	sess.ClientID = clientID
	sess.Tenant = outcome.tenant

	// The exchange answers the session's refresh token: a value of its own, bound
	// to this client, kept only as a hash. A session is exchanged once, since its
	// code is used up.
	refresh := randomToken(refreshTokenBytes)
	sess.RefreshKey = refreshKey(refresh)
	if err := r.Session().SaveRefresh(ctx, sess.RefreshKey, &session.RefreshGrant{
		SessionID: appCode.SessionID,
		ClientID:  clientID,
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

	tok, exp, err := r.Issuer().IssueUser(issuer.UserTokenInput{
		Subject:      sess.Subject,
		Audience:     signIn.Audience,
		ClientID:     signIn.ClientID,
		Scopes:       outcome.scopes,
		LoA:          sess.LoA,
		LoginMethod:  sess.LoginMethod,
		Name:         listedClaim(signIn, registry.ClaimName, sess.Name),
		GivenName:    listedClaim(signIn, registry.ClaimGivenName, sess.GivenName),
		FamilyName:   listedClaim(signIn, registry.ClaimFamilyName, sess.FamilyName),
		SerialNumber: listedClaim(signIn, registry.ClaimSerialNumber, sess.SerialNumber),
		Tenant:       outcome.tenant,
		Thumbprint:   thumbprint,
	})
	if err != nil {
		ctx.Error(err)

		return
	}

	// A sign-in that asked for an ID token gets one, stating what it proved;
	// any other gets none.
	idToken := ""
	if appCode.OpenID {
		idToken, err = r.Issuer().IssueID(issuer.IDTokenInput{
			Subject:  sess.Subject,
			ClientID: signIn.ClientID,
			Nonce:    appCode.Nonce,
			AuthTime: sess.AuthTime,
			ACR:      sess.LoginMethod,
			AMR:      sess.AMR,
			SID:      sess.SID,
		})
		if err != nil {
			ctx.Error(err)

			return
		}
	}

	// The session replaces the app's earlier one under the browser's shared
	// session only now that its code is redeemed. A shared session a sign-out
	// ended meanwhile refuses the redeem, and so does a store that cannot say or
	// cannot write, as unavailable.
	if sess.Shared != "" {
		if err := r.recordRedeemed(ctx, sess.Shared, clientID, appCode.SessionID); err != nil {
			refusing(ctx, lookupReason(err, reasonSessionEnded))
			storeRefusal(ctx, err)

			return
		}
	}
	redeemedOK = true

	r.Audit().UserTokenIssued(ctx, sess.Subject, sess.LoA, sess.LoginMethod, signIn.Audience, outcome.scopes)

	ctx.JSON(&response.Token{
		AccessToken:  tok,
		TokenType:    tokenTypeDPoP,
		ExpiresIn:    exp,
		RefreshToken: refresh,
		IDToken:      idToken,
		Tenants:      outcome.choices,
		Memberships:  outcome.membershipList(),
		// The login-captured signing capabilities ride the code exchange (and
		// only the code exchange — a refresh re-issues a token, it is not a
		// new identification), so the caller can hold them for the session.
		Capabilities: capabilitiesResponse(sess.Capabilities),
	})
}

// capabilitiesResponse maps the session's captured capabilities onto the
// token-response DTO. nil in, nil out — absent capabilities stay absent.
func capabilitiesResponse(c *session.Capabilities) *response.Capabilities {
	if c == nil {
		return nil
	}
	out := &response.Capabilities{
		SignIdentityID:     c.SignIdentityID,
		SigningCertificate: c.SigningCertificate,
		AuthCertificate:    c.AuthCertificate,
		SealsKnown:         c.SealsKnown,
	}
	for _, s := range c.Seals {
		out.Seals = append(out.Seals, response.Seal(s))
	}

	return out
}

// grantClientCredentials mints a DPoP-bound service token, enforcing the
// registry's client ↔ audience ↔ scope matrix. A client that names a tenant is
// a service account acting for that organisation: its membership there is
// checked in the register, the tenant is minted into the token, and its scopes
// are what the registry grant allows AND the membership grants. A client that
// names none is a platform service acting as itself — the registry alone
// decides, no register is consulted, no tenant is minted.
func (r *router) grantClientCredentials(ctx *azugo.Context, thumbprint string) {
	clientID, err := ctx.Form.String("client_id")
	if err != nil {
		ctx.Error(err)

		return
	}

	// A service client proves itself with its secret, by HTTP Basic or in the form.
	secret, presented, ok := clientSecret(ctx, clientID)
	if !ok {
		return
	}
	if !presented {
		refusing(ctx, reasonClient)
		ctx.Error(corehttp.UnauthorizedError{})

		return
	}

	audience, err := ctx.Form.String("audience")
	if err != nil {
		ctx.Error(err)

		return
	}

	scopeValue, err := ctx.Form.StringOptional("scope")
	if err != nil {
		ctx.Error(err)

		return
	}

	var requested []string
	if scopeValue != nil {
		requested = registry.ParseScopeString(*scopeValue)
	}

	tenantValue, err := ctx.Form.StringOptional("tenant")
	if err != nil {
		ctx.Error(err)

		return
	}

	tenant := ""
	if tenantValue != nil {
		tenant = *tenantValue
	}

	if _, err := r.Registry().Authenticate(clientID, secret); err != nil {
		refusing(ctx, reasonClient)
		ctx.Error(corehttp.UnauthorizedError{})

		return
	}

	scopes, err := r.Registry().AllowedScopes(clientID, audience, requested)
	if err != nil {
		refusing(ctx, reasonNotGranted)
		if errors.Is(err, registry.ErrGrantDenied) {
			ctx.Error(corehttp.ForbiddenError{})

			return
		}

		ctx.Error(corehttp.UnauthorizedError{})

		return
	}

	if tenant != "" {
		scopes, err = r.serviceAccountScopes(ctx, clientID, tenant, audience, scopes)
		if err != nil {
			return
		}
	}

	tok, exp, err := r.Issuer().IssueService(issuer.ServiceTokenInput{
		ClientID:   clientID,
		Audience:   audience,
		Scopes:     scopes,
		Tenant:     tenant,
		Thumbprint: thumbprint,
	})
	if err != nil {
		ctx.Error(err)

		return
	}

	r.Audit().ServiceTokenIssued(ctx, clientID, audience, tenant, scopes)

	ctx.JSON(&response.Token{
		AccessToken: tok,
		TokenType:   tokenTypeDPoP,
		ExpiresIn:   exp,
	})
}

// serviceAccountScopes checks that the client is a member of the named
// organisation and narrows the registry-allowed scopes toward audience to what
// that membership grants. On a refusal the error is already written to ctx and a non-nil error
// is returned so the caller stops; the returned scopes are never empty.
func (r *router) serviceAccountScopes(ctx *azugo.Context, clientID, tenant, audience string, allowed []string) ([]string, error) {
	resolver := r.ScopeResolver()
	if resolver == nil {
		// No register, no members: a tenant-named token cannot exist here.
		refusing(ctx, reasonMembership)
		err := pkerrors.NewProblem("err:membership:notMember",
			pkerrors.WithStatus(fasthttp.StatusForbidden),
			pkerrors.WithPublicDetail("this deployment has no membership register"))
		ctx.Error(err)

		return nil, err
	}

	// The register key of a service account is its own client id — the name
	// it authenticated with and carries as its token subject.
	memberships, err := resolver.Memberships(ctx, clientID, registerCompany(tenant))
	if err != nil {
		refusing(ctx, reasonRegister)
		ctx.Log().Warn("membership resolve failed — refusing token issue: " + err.Error())
		if errors.Is(err, rolebyte.ErrAnswerForAnotherSubject) {
			r.Audit().SignInAnsweredForAnother(ctx, clientID)
		}
		problem := pkerrors.NewProblem("err:upstream:unavailable", pkerrors.WithStatus(fasthttp.StatusBadGateway))
		ctx.Error(problem)

		return nil, problem
	}

	chosen, _ := chooseMembership(memberships, tenant)
	if chosen == nil {
		refusing(ctx, reasonMembership)
		err := pkerrors.NewProblem("err:membership:notMember",
			pkerrors.WithStatus(fasthttp.StatusForbidden),
			pkerrors.WithPublicDetail("this account is not a member of that organisation"))
		ctx.Error(err)

		return nil, err
	}

	granted, dropped := shapedScopes(chosen.Scopes)
	warnDroppedScopes(ctx, chosen.TenantID, dropped)

	scopes := intersectScopes(allowed, granted)
	if len(scopes) == 0 {
		// A member, but with no role toward this audience: nothing to mint.
		refusing(ctx, reasonNoRole)
		r.Audit().NoRoleForAudience(ctx, clientID, chosen.TenantID, audience)
		err := pkerrors.NewProblem("err:membership:noRoleForAudience",
			pkerrors.WithStatus(fasthttp.StatusForbidden),
			pkerrors.WithPublicDetail("this account holds no role toward "+audience+" in that organisation"))
		ctx.Error(err)

		return nil, err
	}

	return scopes, nil
}

// grantRefreshToken re-issues a user token within an existing session. The
// caller must be the client the refresh token was issued to and present the same
// DPoP key the session is bound to.
func (r *router) grantRefreshToken(ctx *azugo.Context, thumbprint string) {
	refresh, err := ctx.Form.String("refresh_token")
	if err != nil {
		ctx.Error(err)

		return
	}

	clientID, err := ctx.Form.String("client_id")
	if err != nil {
		ctx.Error(err)

		return
	}

	signIn, ok := r.authenticateSignIn(ctx, clientID)
	if !ok {
		return
	}

	sess, _, ok := refreshBoundSession(ctx, r.Session(), refresh, clientID, thumbprint)
	if !ok {
		return
	}

	// Re-resolved on every refresh, for the client and the membership the
	// session was issued for: this is where a revoked membership actually dies
	// (the leaver guarantee rides short sessions).
	outcome, ok := r.userScopes(ctx, sess, sess.ClientID, sess.Tenant, atRefresh)
	if !ok {
		return
	}

	tok, exp, err := r.Issuer().IssueUser(issuer.UserTokenInput{
		Subject:      sess.Subject,
		Audience:     signIn.Audience,
		ClientID:     signIn.ClientID,
		Scopes:       outcome.scopes,
		LoA:          sess.LoA,
		LoginMethod:  sess.LoginMethod,
		Name:         listedClaim(signIn, registry.ClaimName, sess.Name),
		GivenName:    listedClaim(signIn, registry.ClaimGivenName, sess.GivenName),
		FamilyName:   listedClaim(signIn, registry.ClaimFamilyName, sess.FamilyName),
		SerialNumber: listedClaim(signIn, registry.ClaimSerialNumber, sess.SerialNumber),
		Tenant:       outcome.tenant,
		Thumbprint:   thumbprint,
	})
	if err != nil {
		ctx.Error(err)

		return
	}

	r.Audit().UserTokenIssued(ctx, sess.Subject, sess.LoA, sess.LoginMethod, signIn.Audience, outcome.scopes)

	ctx.JSON(&response.Token{
		AccessToken:  tok,
		TokenType:    tokenTypeDPoP,
		ExpiresIn:    exp,
		RefreshToken: refresh,
		Tenants:      outcome.choices,
		Memberships:  outcome.membershipList(),
	})
}

// mayBeActedFor reports whether a subject token may be exchanged for a token
// acting on its subject's behalf: any person, and a service only when the
// token carries the tenant a service account acts for.
func mayBeActedFor(subject *claims.Claims) bool {
	return !subject.IsService() || subject.Tenant != ""
}

// grantTokenExchange implements RFC 8693 token exchange so a confidential
// client can obtain a token that acts on behalf of an end user toward another
// service. The presented subject token (one this issuer minted) names the user;
// the minted token carries that user as its subject, records the requesting
// client in the actor chain, is sender-constrained to the requesting client's
// DPoP key, and carries the login method + assurance forward so a downstream
// login⇒signing binding still applies. Downstream services owner-filter on the
// user subject exactly as for a direct user call.
func (r *router) grantTokenExchange(ctx *azugo.Context, thumbprint string) {
	clientID, err := ctx.Form.String("client_id")
	if err != nil {
		ctx.Error(err)

		return
	}

	// A service client proves itself with its secret, by HTTP Basic or in the form.
	secret, presented, ok := clientSecret(ctx, clientID)
	if !ok {
		return
	}
	if !presented {
		refusing(ctx, reasonClient)
		ctx.Error(corehttp.UnauthorizedError{})

		return
	}

	audience, err := ctx.Form.String("audience")
	if err != nil {
		ctx.Error(err)

		return
	}

	subjectToken, err := ctx.Form.String("subject_token")
	if err != nil {
		ctx.Error(err)

		return
	}

	// subject_token_type, when supplied, must name an access token — the only
	// token type the platform exchanges.
	st, err := ctx.Form.StringOptional("subject_token_type")
	if err != nil {
		ctx.Error(err)

		return
	}

	if st != nil && *st != tokenTypeAccessToken {
		ctx.Error(azugo.ParamInvalidError{Name: "subject_token_type", Tag: "eq=" + tokenTypeAccessToken})

		return
	}

	scopeValue, err := ctx.Form.StringOptional("scope")
	if err != nil {
		ctx.Error(err)

		return
	}

	var requested []string
	if scopeValue != nil {
		requested = registry.ParseScopeString(*scopeValue)
	}

	// Authenticate the requesting (delegating) client.
	if _, err := r.Registry().Authenticate(clientID, secret); err != nil {
		refusing(ctx, reasonClient)
		ctx.Error(corehttp.UnauthorizedError{})

		return
	}

	// The presented subject token must be one this issuer minted and still
	// valid; its subject names the user being acted for.
	subject, connection, err := r.Issuer().ParseSubjectToken(subjectToken)
	if err != nil {
		refusing(ctx, reasonSubjectToken)
		ctx.Error(corehttp.UnauthorizedError{})

		return
	}

	// A user (or an already-delegated token, which still names a user) may be
	// acted for. A service subject may be acted for only when its token names
	// the organisation it acts for — a service account's tenant-named token,
	// which nothing but a verified membership mints. A platform service acting
	// as itself (no tenant) cannot be impersonated: "service acts as itself"
	// stays distinct from "someone acts for a service account".
	if !mayBeActedFor(subject) {
		refusing(ctx, reasonDelegation)
		r.Audit().DelegationRefused(ctx, clientID, subject.Subject, "a platform service acting as itself cannot be acted for")
		ctx.Error(corehttp.ForbiddenError{})

		return
	}

	// The subject token must have been issued for the client itself or for an
	// audience it acts from (registry act_from): a token one product's edge holds
	// cannot be exchanged by another product's edge, nor a token delegated to one
	// service by a different one.
	if !r.Registry().MayActFrom(clientID, subject.Audience) {
		refusing(ctx, reasonDelegation)
		r.Audit().DelegationRefused(ctx, clientID, subject.Subject, "the subject token was issued for an audience this client does not act from")
		ctx.Error(corehttp.ForbiddenError{})

		return
	}

	// An AI app's token stops at once when its connection ends, though it has not
	// expired: it is exchanged only while the connection it names is live. It is
	// known by what it is (the assistant's way, and the app's own client id, which
	// a token made by an exchange never names), not by the registry, so an app no
	// longer enabled there is refused rather than exchanged unchecked.
	if subject.LoginMethod == identity.LoginAssistant && subject.ClientID != "" &&
		!r.appConnectionLive(ctx, clientID, subject, connection) {
		return
	}

	// The target audience + scopes are authorized against the same grant matrix
	// that governs client-credentials, but a scope outside the grant is left out
	// rather than refusing the whole exchange: a box the deployment has not
	// granted yet then costs its holder that box, not every call. An exchange
	// whose asked scopes are all outside the grant is still refused.
	scopes, left, err := r.Registry().ExchangeScopes(clientID, audience, requested)
	warnLeftOutScopes(ctx, clientID, audience, left)
	if err != nil {
		refusing(ctx, reasonNotGranted)
		if errors.Is(err, registry.ErrGrantDenied) {
			ctx.Error(corehttp.ForbiddenError{})

			return
		}

		ctx.Error(corehttp.UnauthorizedError{})

		return
	}
	// A token made through an AI app's assistant carries what the person and
	// the assistant both may do; what is exchanged from it carries no box more,
	// and of the client's levels only those its grant names for an assistant.
	if subject.LoginMethod == identity.LoginAssistant {
		scopes = narrowForAssistant(scopes, subject.Scope, r.Registry().AssistantLevels(clientID, audience))
	}

	tok, exp, err := r.Issuer().IssueDelegated(issuer.DelegatedTokenInput{
		Subject:      subject.Subject,
		Audience:     audience,
		Scopes:       scopes,
		LoA:          subject.LoA,
		LoginMethod:  subject.LoginMethod,
		SerialNumber: subject.SerialNumber,
		Tenant:       subject.Tenant,
		Actor:        &claims.Actor{Subject: clientID, Act: subject.Act},
		Thumbprint:   thumbprint,
	})
	if err != nil {
		ctx.Error(err)

		return
	}

	r.Audit().DelegatedTokenIssued(ctx, clientID, subject.Subject, audience, scopes)

	// The answer names the scope issued, an empty one included: a scope left
	// out, or an assistant's narrowing, makes it differ from the one asked, and
	// an answer without it would read as the one asked [RFC 8693 §2.2.1].
	issued := strings.Join(scopes, " ")
	ctx.JSON(&response.Token{
		AccessToken:     tok,
		TokenType:       tokenTypeDPoP,
		ExpiresIn:       exp,
		IssuedTokenType: tokenTypeAccessToken,
		Scope:           &issued,
	})
}

// listedClaim answers value when the client's row lists claim, and nothing
// otherwise: a token carries only the personal claims its client asks for, and the
// identity code only where the row asks for it. The session keeps them all.
func listedClaim(c registry.SignInClient, claim, value string) string {
	if slices.Contains(c.Claims, claim) {
		return value
	}

	return ""
}
