package routes

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/go-make-bytes/authbyte/registry"
	"github.com/go-make-bytes/authbyte/rolebyte"
	"github.com/go-make-bytes/authbyte/session"

	"azugo.io/azugo"
	"github.com/valyala/fasthttp"
	"go.uber.org/zap"
)

// sharedCookie names the browser's shared session: its id and a secret, joined
// by a dot. The store keeps only the secret's hash, replaced at every sign-in.
const (
	sharedCookie      = "authbyte_sso"
	sharedIDBytes     = 16
	sharedSecretBytes = 32
)

// Why a live shared session did not answer an app, as audited.
const (
	refusedWay        = "way"
	refusedAge        = "age"
	refusedIdentity   = "identity"
	refusedMembership = "membership"
	refusedRegister   = "register"
)

// Why a shared session ended, as audited.
const (
	endedAnotherPerson = "another person"
	endedSignOut       = "sign-out"
)

// clock is the time the shared session is measured against; a test sets it.
var clock = time.Now

func sharedSecretHash(secret string) string {
	sum := sha256.Sum256([]byte("authbyte shared session\x00" + secret))

	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// browserShared is the browser's live shared session and its id, or nil. A
// cookie that names none, or names one with another secret, is cleared; a store
// that cannot answer leaves it, and the request goes on as without one.
func (r *router) browserShared(ctx *azugo.Context) (string, *session.Shared) {
	id, sh, _ := r.readShared(ctx)

	return id, sh
}

// readShared is browserShared for a caller that must tell the two apart: the
// error is the store's, when it could not say whether there is one.
func (r *router) readShared(ctx *azugo.Context) (string, *session.Shared, error) {
	id, sh, current, err := r.cookieShared(ctx)
	if sh == nil {
		return "", nil, err
	}
	if sh.Expired(clock()) {
		clearCookie(ctx, sharedCookie)

		return "", nil, nil
	}
	// A replaced secret signs nobody in, and its cookie stays: the browser's
	// sign-out still has to name the session.
	if !current {
		return "", nil, nil
	}

	return id, sh, nil
}

// cookieShared is the shared session the browser's cookie names by its id,
// whatever secret the cookie holds, and whether that secret is the current one.
// Only the current secret signs anybody in (readShared). A cookie holding a
// replaced one, as a browser is left with when the answers of two sign-ins cross,
// still names the session to be ended: by the browser's sign-out, or by another
// person's sign-in. A sign-in of the same person joins it, without the ways
// proved before (joinShared).
func (r *router) cookieShared(ctx *azugo.Context) (string, *session.Shared, bool, error) {
	v := readCookie(ctx, sharedCookie)
	if v == "" {
		return "", nil, false, nil
	}

	id, secret, ok := strings.Cut(v, ".")
	if !ok || len(id) != base64.RawURLEncoding.EncodedLen(sharedIDBytes) ||
		len(secret) != base64.RawURLEncoding.EncodedLen(sharedSecretBytes) {
		clearCookie(ctx, sharedCookie)

		return "", nil, false, nil
	}

	sh, err := r.Session().LoadShared(ctx, id)
	if err != nil {
		if errors.Is(err, session.ErrNotFound) {
			clearCookie(ctx, sharedCookie)

			return "", nil, false, nil
		}
		ctx.Log().Warn("the shared session could not be read", zap.Error(err))

		return "", nil, false, err
	}
	current := subtle.ConstantTimeCompare([]byte(sharedSecretHash(secret)), []byte(sh.SecretHash)) == 1

	return id, sh, current, nil
}

// sharedWay is the way of sh that may answer req with no sign-in, or nil and why
// not. The reason is "" when the request never asked to be answered so: the
// client is neither single sign-on nor an AI app, or it asked for a sign-in now.
func (r *router) sharedWay(ctx *azugo.Context, req *authorizeRequest, sh *session.Shared, now time.Time) (*session.Way, string) {
	ask := req.signAsk
	// An AI app is answered with the assistant page, where the person chooses.
	if (!req.client.SingleSignOn && req.client.Kind != registry.KindAIApp) || ask.login || ask.selectAccount || (ask.maxAge != nil && *ask.maxAge == 0) {
		return nil, ""
	}

	offered := r.offered(req.client)
	tooOld := false
	var way *session.Way
	for i := len(sh.Ways) - 1; i >= 0; i-- {
		w := sh.Ways[i]
		if !now.Before(w.Ends) || !slices.Contains(offered, w.Method) ||
			(len(req.named) > 0 && !slices.Contains(req.named, w.Method)) {
			continue
		}
		// [OIDC Core §3.1.2.1] max_age: an authentication older than it, or of
		// no known time, is not an answer.
		if ask.maxAge != nil && (w.AuthTime == 0 || now.Unix()-w.AuthTime > *ask.maxAge) {
			tooOld = true

			continue
		}
		way = &w

		break
	}
	switch {
	case way == nil && tooOld:
		return nil, refusedAge
	case way == nil:
		return nil, refusedWay
	}

	// The client needs no identity the person lacks: a code where its tokens
	// carry one.
	if slices.Contains(req.client.Claims, registry.ClaimSerialNumber) && sh.SerialNumber == "" {
		return nil, refusedIdentity
	}

	// A person the token issue would refuse for want of a membership is not
	// answered silently: they get the page, and so a way to choose another. The
	// register dates the membership it is asked for, so it is told the
	// organisation the request names: with none named it would date a person's
	// only one, though the token issue may refuse the one they asked for.
	if resolver := r.ScopeResolver(); resolver != nil && r.Registry().MembershipRequired(req.clientID, true) {
		ms, err := resolver.Memberships(ctx, rolebyte.PersonKey(sh.Subject), registerCompany(req.tenant))
		if err != nil {
			return nil, refusedRegister
		}
		if len(ms) == 0 {
			return nil, refusedMembership
		}
	}

	return way, ""
}

// answerFromShared signs req's person in from the browser's shared session, when
// it fits the request: an app with no page, an AI app with the assistant page.
// answered is false when the request goes on as without one.
func (r *router) answerFromShared(ctx *azugo.Context, req *authorizeRequest) (answered bool) {
	id, sh := r.browserShared(ctx)
	if sh == nil {
		return false
	}

	now := clock()
	way, why := r.sharedWay(ctx, req, sh, now)
	if way == nil {
		if why != "" {
			r.Audit().SharedSessionRefused(ctx, req.clientID, why)
		}

		return false
	}

	// A new app session of the shared one: the person, and the way it proved,
	// ending when that way ends.
	sess := &session.Session{
		Subject:         sh.Subject,
		Name:            sh.Name,
		GivenName:       sh.GivenName,
		FamilyName:      sh.FamilyName,
		SerialNumber:    sh.SerialNumber,
		LoA:             way.LoA,
		LoginMethod:     way.Method,
		DirectoryIssuer: sh.DirectoryIssuer,
		DirectoryGuest:  sh.DirectoryGuest,
		Shared:          id,
	}
	stampSignIn(sess, way.AuthTime, way.AMR)

	// An AI app's connection is recorded under no shared session.
	ai := req.client.Kind == registry.KindAIApp
	if ai {
		sess.Shared = ""
	}

	// Measured now, not before the register was asked, so the session ends no
	// later than the way.
	left := way.Ends.Sub(clock())
	if left <= 0 {
		return false
	}
	sid := randomToken(24)
	if err := r.Session().CreateSession(ctx, sid, sess, left); err != nil {
		ctx.Error(err)

		return true
	}
	// The session is recorded under the shared one only when its code is
	// redeemed, so the app's earlier session goes on until then. The answer
	// stands only while the shared session is still there; one a sign-out ended
	// is not answered, and the session made for it is ended here, the request
	// going on as without a shared session.
	if !r.sharedLive(ctx, id) {
		r.endAppSession(ctx, sid)

		return false
	}

	if ai {
		binding := bindBrowser(ctx)
		flow := newFlow(req, req.named, binding, false)
		flow.SharedID = id
		r.Audit().SharedSessionReused(ctx, sh.Subject, req.clientID, way.Method)
		r.askAssistant(ctx, flow, sid, sess, binding)

		return true
	}

	appCode := randomToken(24)
	if err := r.Session().SaveAppCode(ctx, appCode, &session.AppCode{
		SessionID:           sid,
		CodeChallenge:       req.challenge,
		CodeChallengeMethod: req.method,
		ClientID:            req.clientID,
		RedirectURI:         req.redirectURI,
		Tenant:              req.tenant,
		OpenID:              req.idAsk.openID,
		Nonce:               req.idAsk.nonce,
	}, appCodeTTL); err != nil {
		ctx.Error(err)

		return true
	}

	r.Audit().SharedSessionReused(ctx, sh.Subject, req.clientID, way.Method)

	if ctx.Method() == fasthttp.MethodPost {
		ctx.StatusCode(fasthttp.StatusSeeOther)
	}
	// The client's own redirect address, validated with its request.
	ctx.RedirectUnsafe(appendCodeState(req.redirectURI, r.issuerID(), appCode, req.spaState))

	return true
}

// joinShared makes a completed sign-in the browser's shared session: the same
// person's gains the way and a new secret, its end moving only as Shared.Keep
// says; anyone else's is ended with the app sessions signed in under it, and a
// new one is made. It answers the shared session's id and the end of the way just
// kept, for the sign-in's own app session, and sets the cookie.
func (r *router) joinShared(ctx *azugo.Context, sess *session.Session) (string, time.Time, error) {
	now := clock()
	way := session.Way{
		Method:   sess.LoginMethod,
		LoA:      sess.LoA,
		AuthTime: sess.AuthTime,
		AMR:      sess.AMR,
		SignedIn: now,
		Ends:     now.Add(r.Config().SessionTTL),
	}
	secret := randomToken(sharedSecretBytes)

	// The session the cookie names, whatever secret it holds: a sign-in of its
	// person joins it, since it left the browser before the answer of the sign-in
	// that replaced the secret arrived, and gets the current one.
	id, sh, current, _ := r.cookieShared(ctx)
	switch {
	case sh == nil:
	case sh.Subject != sess.Subject:
		// A failure is logged there; the sign-in of the new person goes on.
		_ = r.endShared(ctx, id, sh.Subject, endedAnotherPerson)
	case !sh.Expired(now):
		sh.SecretHash = sharedSecretHash(secret)
		if !current {
			// Only the current secret vouches for the ways proved before. With a
			// replaced one the way proved now stands alone, or an old cookie and a
			// weaker sign-in would together answer as the stronger one.
			sh.Ways = nil
		}
		sh.Keep(way)
		r.keepPerson(sh, sess)
		err := r.Session().ReplaceShared(ctx, id, sh)
		if err != nil && !errors.Is(err, session.ErrNotFound) {
			return "", time.Time{}, err
		}
		if err == nil {
			r.Audit().SharedSessionCreated(ctx, sess.Subject, way.Method)
			setCookie(ctx, sharedCookie, id+"."+secret, sh.ExpiresAt.Sub(now))

			return id, sh.Ways[len(sh.Ways)-1].Ends, nil
		}
		// Ended while this sign-in completed: a new one below.
	}

	id = randomToken(sharedIDBytes)
	sh = &session.Shared{SecretHash: sharedSecretHash(secret)}
	sh.Keep(way)
	r.keepPerson(sh, sess)
	if err := r.Session().CreateShared(ctx, id, sh); err != nil {
		return "", time.Time{}, err
	}

	r.Audit().SharedSessionCreated(ctx, sess.Subject, way.Method)
	setCookie(ctx, sharedCookie, id+"."+secret, sh.ExpiresAt.Sub(now))

	return id, sh.Ways[len(sh.Ways)-1].Ends, nil
}

// keepPerson writes the person a sign-in proved onto the shared session.
func (r *router) keepPerson(sh *session.Shared, sess *session.Session) {
	sh.Subject = sess.Subject
	sh.Name = sess.Name
	sh.GivenName = sess.GivenName
	sh.FamilyName = sess.FamilyName
	sh.SerialNumber = sess.SerialNumber
	sh.DirectoryIssuer = sess.DirectoryIssuer
	sh.DirectoryGuest = sess.DirectoryGuest
}

// recordRedeemed records the app session sid, whose code was just redeemed,
// under the shared session it belongs to, and ends the session that client had
// there before: the app replaced its own session with this one. It is called when
// the app redeems the code of sid, never at the code's issue, so a sign-in the app
// is refused leaves its earlier session working.
//
// The error is session.ErrNotFound when the shared session is gone, and the
// store's when it could not say or could not write. Either way the redeem is
// refused, since a session no sign-out reaches must not stay live. The earlier
// session is ended only once the new one is recorded and the shared session is
// seen to be still there; until it has ended it stays listed, so a sign-out
// reaches it whatever fails on the way.
func (r *router) recordRedeemed(ctx *azugo.Context, shared, client, sid string) error {
	sh, err := r.Session().LoadShared(ctx, shared)
	if err != nil {
		return err
	}
	previous, err := r.Session().PutSharedApp(ctx, shared, client, sid, sh.ExpiresAt)
	if err != nil {
		return err
	}
	// Read again: a sign-out that took the list before the record was written has
	// not ended sid.
	if _, err := r.Session().LoadShared(ctx, shared); err != nil {
		return err
	}
	if previous == "" || previous == sid {
		return nil
	}
	if r.endAppSession(ctx, previous) {
		if err := r.Session().SharedAppEnded(ctx, shared, previous); err != nil {
			ctx.Log().Warn("an ended app session stays listed under its shared session", zap.Error(err))
		}
	}

	return nil
}

// sharedLive reports whether the shared session id is still there; a store that
// cannot answer counts as no.
func (r *router) sharedLive(ctx *azugo.Context, id string) bool {
	_, err := r.Session().LoadShared(ctx, id)

	return err == nil
}

// endShared ends the shared session id of subject and every app session signed
// in under it, with their refresh grants, so no app renews from this moment. Of
// two ends at once, the one that took the list ends the sessions and records the
// end, with how many it ended; one already gone ends nothing. The error is the
// store's, when the session could not be ended.
func (r *router) endShared(ctx *azugo.Context, id, subject, reason string) error {
	if id == "" {
		return nil
	}

	apps, err := r.Session().EndShared(ctx, id)
	if err != nil {
		if errors.Is(err, session.ErrNotFound) {
			return nil
		}
		ctx.Log().Warn("a shared session, or the app sessions under it, could not be ended", zap.Error(err))

		return err
	}
	for _, sid := range apps {
		r.endAppSession(ctx, sid)
	}

	r.Audit().SharedSessionEnded(ctx, subject, reason, len(apps))

	return nil
}

// endAppSession ends one app session and its refresh grant: the app's next
// refresh is refused. It answers whether the session is known to have ended.
func (r *router) endAppSession(ctx *azugo.Context, sid string) bool {
	sess, err := r.Session().LoadSession(ctx, sid)
	if err == nil && sess.RefreshKey != "" {
		if err := r.Session().DeleteRefresh(ctx, sess.RefreshKey); err != nil {
			ctx.Log().Warn("an app session's refresh grant could not be removed", zap.Error(err))
		}
	}
	if err := r.Session().DeleteSession(ctx, sid); err != nil {
		ctx.Log().Warn("an app session could not be ended", zap.Error(err))

		return false
	}

	return true
}
