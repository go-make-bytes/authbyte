// Package audit records the Identity/Auth service's audit events through the
// platform's reusable emitter libraries:
//
// - NIS2-audit (NIS2 security telemetry) via go-sec-events — login and logout,
// user- and service-token issuance, and authorization denials — emitted as
// structured security events the log pipeline ships to the SIEM.
// - GDPR-audit (GDPR personal-data access) via go-gdpr-audit — the identity-record
// writes the login flow performs (identity.upsert) — posted synchronously to
// the access-audit service.
//
// This replaces the original interim, log-only seam: the call sites are stable
// (a small Recorder façade), and the events now carry the shared broker envelope.
// The Recorder is constructed once and held on the App; the GDPR client is
// OPTIONAL — when access-audit is not configured the GDPR-audit methods are no-ops
// so the service still runs (development), while NIS2-audit always emits.
package audit

import (
	"strings"

	"azugo.io/azugo"
	"go.uber.org/zap"

	"github.com/gmb-lib/go-authbyte/claims"
	"github.com/gmb-lib/go-gdpr-audit/gdpr"
	"github.com/gmb-lib/go-platform-kit/broker"
	"github.com/gmb-lib/go-sec-events/secevents"
)

// Security event types this service emits. Login uses the canonical
// go-sec-events type; token issuance uses these service-specific types
// alongside the library's service-token type.
const (
	eventUserToken = "auth.user_token" // user access-token issued/refreshed
)

// Recorder emits the auth service's NIS2-audit security events and GDPR-audit
// personal-data-access records. It is safe for concurrent use.
type Recorder struct {
	sec  *secevents.Emitter
	gdpr *gdpr.Client // optional; nil when access-audit is not configured
	log  *zap.Logger
}

// New builds a Recorder. sec is required (NIS2-audit always emits); gdprClient may
// be nil (GDPR-audit methods then no-op).
func New(sec *secevents.Emitter, gdprClient *gdpr.Client, log *zap.Logger) *Recorder {
	if log == nil {
		log = zap.NewNop()
	}

	return &Recorder{sec: sec, gdpr: gdprClient, log: log}
}

// logger returns the request-correlated logger when a request context is present —
// so a fallback/diagnostic line is joinable to its request by correlation id +
// trace id — else the component logger for a context-free background path.
func (r *Recorder) logger(ctx *azugo.Context) *zap.Logger {
	if ctx != nil {
		return ctx.Log()
	}

	return r.log
}

// ---- NIS2-audit — security telemetry (go-sec-events → SIEM) -------------------

// LoginSuccess records a successful interactive login.
func (r *Recorder) LoginSuccess(ctx *azugo.Context, actorID, loa, method string) {
	r.auth(ctx, actorID, loa, method, broker.OutcomeSuccess, "")
}

// LoginFailure records a failed login (no subject established).
func (r *Recorder) LoginFailure(ctx *azugo.Context, reason string) {
	r.auth(ctx, "", "", "", broker.OutcomeFailure, reason)
}

// SessionEnded records a session ended at its client's request, server to server:
// its refresh token renews nothing from now on.
func (r *Recorder) SessionEnded(ctx *azugo.Context, actorID, method string) {
	attrs := map[string]any{secevents.AttrKind: "session_ended"}
	if method != "" {
		attrs[secevents.AttrMethod] = method
	}

	r.emit(ctx, secevents.EventAuthentication, secevents.SeverityInfo, broker.OutcomeSuccess,
		actorRef(actorID, "user", ""), attrs)
}

// ConnectionSignedOut records an AI app's connection signed out by a person, its
// own, or by an administrator of its workspace: actorID did it, personID's app
// (clientID) stopped.
func (r *Recorder) ConnectionSignedOut(ctx *azugo.Context, actorID, personID, clientID string, byAdministrator bool) {
	by := "person"
	if byAdministrator {
		by = "administrator"
	}

	r.emit(ctx, secevents.EventAuthentication, secevents.SeverityInfo, broker.OutcomeSuccess,
		actorRef(actorID, "user", ""), map[string]any{
			secevents.AttrKind: "connection_signed_out", "person": personID, "client": clientID, "by": by,
		})
}

// Logout records the browser's leg of a sign-out. It names no person: the
// session is ended server to server (SessionEnded), and the browser's address
// carries no value that names it. Federated indicates the browser was sent on to
// the provider's logout to clear its SSO cookie.
func (r *Recorder) Logout(ctx *azugo.Context, actorID, method string, federated bool) {
	attrs := map[string]any{secevents.AttrKind: "logout", "federated": federated}
	if method != "" {
		attrs[secevents.AttrMethod] = method
	}

	r.emit(ctx, secevents.EventAuthentication, secevents.SeverityInfo, broker.OutcomeSuccess,
		actorRef(actorID, "user", ""), attrs)
}

// SharedSessionCreated records a sign-in that made, or renewed, the browser's
// shared session for the person.
func (r *Recorder) SharedSessionCreated(ctx *azugo.Context, actorID, method string) {
	r.emit(ctx, secevents.EventAuthentication, secevents.SeverityInfo, broker.OutcomeSuccess,
		actorRef(actorID, "user", ""), map[string]any{secevents.AttrKind: "shared_session_created", secevents.AttrMethod: method})
}

// SharedSessionReused records an app signed in from the browser's shared
// session, with no page shown.
func (r *Recorder) SharedSessionReused(ctx *azugo.Context, actorID, clientID, method string) {
	r.emit(ctx, secevents.EventAuthentication, secevents.SeverityInfo, broker.OutcomeSuccess,
		actorRef(actorID, "user", ""), map[string]any{
			secevents.AttrKind: "shared_session_reused", secevents.AttrMethod: method, "client": clientID,
		})
}

// SharedSessionRefused records an app the browser's live shared session could
// not answer, and why (way, age, identity, membership, register); the person is
// asked to sign in instead. It names no person.
func (r *Recorder) SharedSessionRefused(ctx *azugo.Context, clientID, reason string) {
	r.emit(ctx, secevents.EventAuthentication, secevents.SeverityInfo, broker.OutcomeFailure,
		actorRef("", "user", ""), map[string]any{
			secevents.AttrKind: "shared_session_refused", secevents.AttrReason: reason, "client": clientID,
		})
}

// SharedSessionEnded records the browser's shared session ended, why (another
// person signed in, or a sign-out), and how many app sessions ended with it.
func (r *Recorder) SharedSessionEnded(ctx *azugo.Context, actorID, reason string, sessions int) {
	r.emit(ctx, secevents.EventAuthentication, secevents.SeverityInfo, broker.OutcomeSuccess,
		actorRef(actorID, "user", ""), map[string]any{
			secevents.AttrKind: "shared_session_ended", secevents.AttrReason: reason, "sessions": sessions,
		})
}

func (r *Recorder) auth(ctx *azugo.Context, actorID, loa, method string, outcome broker.Outcome, reason string) {
	sev := secevents.SeverityInfo
	if outcome != broker.OutcomeSuccess {
		sev = secevents.SeverityWarning
	}

	attrs := map[string]any{}
	if method != "" {
		attrs[secevents.AttrMethod] = method
	}
	if loa != "" {
		attrs["loa"] = loa
	}
	if reason != "" {
		attrs[secevents.AttrReason] = reason
	}

	r.emit(ctx, secevents.EventAuthentication, sev, outcome, actorRef(actorID, "user", loa), attrs)
}

// UserTokenIssued records issuance (or refresh) of a DPoP-bound user token.
func (r *Recorder) UserTokenIssued(ctx *azugo.Context, subject, loa, method, audience string, scopes []string) {
	attrs := map[string]any{"audience": audience, "scopes": scopes}
	if method != "" {
		attrs[secevents.AttrMethod] = method
	}

	r.emit(ctx, eventUserToken, secevents.SeverityInfo, broker.OutcomeSuccess, actorRef(subject, "user", loa), attrs)
}

// ServiceTokenIssued records issuance of a DPoP-bound service (client-credentials)
// token.
func (r *Recorder) ServiceTokenIssued(ctx *azugo.Context, clientID, audience, tenant string, scopes []string) {
	attrs := map[string]any{secevents.AttrKind: secevents.TokenKindIssuance, "audience": audience, "scopes": scopes}
	if tenant != "" {
		// A service account's token names the organisation it acts for, so the
		// record answers "which machines minted for tenant T, and when" — and a
		// credential minting across many tenants is as loud as it should be.
		attrs["tenant"] = tenant
	}
	r.emit(ctx, secevents.EventServiceToken, secevents.SeverityInfo, broker.OutcomeSuccess,
		actorRef(clientID, "service", ""), attrs)
}

// DelegationRefused records that a client asked to act on behalf of a subject
// and was refused: the subject is a platform service acting as itself, whose
// identity no client may borrow. Emitted as an authorization denial so the
// attempt is visible where every other refusal is.
func (r *Recorder) DelegationRefused(ctx *azugo.Context, clientID, subject, reason string) {
	r.emit(ctx, secevents.EventAuthZDenied, secevents.SeverityWarning, broker.OutcomeFailure,
		actorRef(clientID, "service", ""),
		map[string]any{
			secevents.AttrKind:   "delegation",
			secevents.AttrReason: reason,
			"on_behalf_of":       subject,
		})
}

// NoRoleForAudience records that a service account asked for a token in an
// organisation it is a member of, and was refused because its membership grants
// nothing toward the audience.
func (r *Recorder) NoRoleForAudience(ctx *azugo.Context, clientID, tenant, audience string) {
	r.emit(ctx, secevents.EventAuthZDenied, secevents.SeverityWarning, broker.OutcomeFailure,
		actorRef(clientID, "service", ""),
		map[string]any{
			secevents.AttrKind:   "service-account",
			secevents.AttrReason: "the membership grants no scope toward the audience",
			"audience":           audience,
			"tenant":             tenant,
		})
}

// SignInAnsweredForAnother records that the membership register, asked about
// the subject being signed in, answered about someone else. Nothing was minted;
// the issue failed closed. A healthy deployment never produces it, so it is an
// authorization denial at warning severity, the event an alert watches for.
func (r *Recorder) SignInAnsweredForAnother(ctx *azugo.Context, asked string) {
	kind := "user"
	if strings.HasPrefix(asked, "svc:") {
		kind = "service"
	}
	r.emit(ctx, secevents.EventAuthZDenied, secevents.SeverityWarning, broker.OutcomeFailure,
		actorRef(asked, kind, ""),
		map[string]any{
			secevents.AttrKind:   "sign-in",
			secevents.AttrReason: "the register answered for another subject",
		})
}

// DelegatedTokenIssued records issuance of a DPoP-bound on-behalf-of token
// (token exchange): the requesting service acting for a user toward an
// audience. The acting service is the event actor; the user it acts for is
// recorded as on_behalf_of so the delegation is auditable.
func (r *Recorder) DelegatedTokenIssued(ctx *azugo.Context, clientID, onBehalfOf, audience string, scopes []string) {
	r.emit(ctx, secevents.EventServiceToken, secevents.SeverityInfo, broker.OutcomeSuccess,
		actorRef(clientID, "service", ""),
		map[string]any{
			secevents.AttrKind: secevents.TokenKindIssuance,
			"delegation":       true,
			"on_behalf_of":     onBehalfOf,
			"audience":         audience,
			"scopes":           scopes,
		})
}

// emit builds a security envelope and delivers it through go-sec-events. All
// call sites are request-scoped, so ctx is always present.
func (r *Recorder) emit(ctx *azugo.Context, eventType string, sev secevents.Severity, outcome broker.Outcome, actor *broker.Actor, attrs map[string]any) {
	if r == nil || r.sec == nil {
		return
	}
	if attrs == nil {
		attrs = map[string]any{}
	}
	attrs[secevents.AttrSeverity] = string(sev)

	ev := &broker.Envelope{
		EventType:  eventType,
		Categories: []broker.Category{broker.CategorySecurity},
		Actor:      actor,
		Outcome:    outcome,
		IP:         clientIP(ctx),
		Attributes: attrs,
	}

	if err := r.sec.Emit(ctx, ev); err != nil {
		r.logger(ctx).Error("security event emission failed", zap.String("event_type", eventType), zap.Error(err))
	}
}

// ---- GDPR-audit — personal-data access (go-gdpr-audit → access-audit) ---------

// IdentityWritten records the personal-data write the login flow performs on the
// identity record: IdentityCreated on first login, IdentityUpdated on a profile
// refresh. Routine (fail-open): a delivery problem is buffered by the client and
// logged, never failing the login (the back-pressure contract). No-op when the
// GDPR client is not configured.
func (r *Recorder) IdentityWritten(ctx *azugo.Context, subjectID, loa string, created bool) {
	if r == nil || r.gdpr == nil {
		return
	}

	id := gdpr.Identity{
		Actor:     broker.Actor{ID: subjectID, Type: "user", Assurance: loa},
		SubjectID: subjectID,
		Purpose:   gdpr.PurposeAccountManagement,
		Channel:   gdpr.ChannelInteractive,
	}

	var err error
	if created {
		err = r.gdpr.IdentityCreated(ctx, id)
	} else {
		err = r.gdpr.IdentityUpdated(ctx, id)
	}

	if err != nil {
		// Non-fatal for the user operation (graceful degradation); alert on the
		// client's `dropped` metric instead of failing logins on audit pressure.
		r.logger(ctx).Warn("gdpr access record not persisted (non-fatal)",
			zap.Bool("created", created), zap.Error(err))
	}
}

// IdentityRegistered records the personal-data write an administrator performs
// by registering a person before their first login: IdentityCreated when the
// call created the person, IdentityUpdated when the person was already known.
// The actor is the administrator, the subject the registered person. Routine
// (fail-open), like the login path's own record. No-op when the GDPR client is
// not configured.
func (r *Recorder) IdentityRegistered(ctx *azugo.Context, actorID, actorLoA, personSub string, created bool) {
	if r == nil || r.gdpr == nil {
		return
	}

	// A service registering a person (a register adding its workers) acts system
	// to system; an administrator acts interactively.
	actor, channel := broker.Actor{ID: actorID, Type: "user", Assurance: actorLoA}, gdpr.ChannelInteractive
	if strings.HasPrefix(actorID, claims.ServiceSubjectPrefix) {
		actor, channel = broker.Actor{ID: actorID, Type: "service"}, gdpr.ChannelBackground
	}

	id := gdpr.Identity{
		Actor:     actor,
		SubjectID: personSub,
		Purpose:   gdpr.PurposeAccountManagement,
		Channel:   channel,
	}

	var err error
	if created {
		err = r.gdpr.IdentityCreated(ctx, id)
	} else {
		err = r.gdpr.IdentityUpdated(ctx, id)
	}

	if err != nil {
		r.logger(ctx).Warn("gdpr access record not persisted (non-fatal)",
			zap.Bool("created", created), zap.Error(err))
	}
}

// IdentityCodeRead records that a service read a person's identity code: the
// service as the actor, the person as the subject, and never the code. Routine
// (fail-open): the service that asked records the disclosure it makes onward,
// and that record is the one that gates. No-op when the GDPR client is not
// configured.
func (r *Recorder) IdentityCodeRead(ctx *azugo.Context, callerID, personSub string) {
	if r == nil || r.gdpr == nil {
		return
	}

	err := r.gdpr.Record(ctx, gdpr.EventIdentityRead, gdpr.Access{
		Actor:        broker.Actor{ID: callerID, Type: "service"},
		DataSubjects: []string{personSub},
		Resource:     broker.Resource{Type: gdpr.ResourceIdentity, ID: personSub},
		Operation:    broker.OpRead,
		LawfulBasis:  gdpr.BasisLegitimateInterest,
		Purpose:      gdpr.PurposeAccountManagement,
		Channel:      gdpr.ChannelBackground,
		Attributes:   map[string]any{"what": "identityCode"},
	})
	if err != nil {
		r.logger(ctx).Warn("gdpr access record not persisted (non-fatal)",
			zap.String("event_type", gdpr.EventIdentityRead), zap.Error(err))
	}
}

// actorRef returns a broker.Actor pointer when it carries any identity, else nil.
func actorRef(id, typ, assurance string) *broker.Actor {
	if id == "" && assurance == "" {
		return nil
	}

	return &broker.Actor{ID: id, Type: typ, Assurance: assurance}
}

// clientIP is the client's address as the framework resolves it: the
// connection's peer, or, when that peer is a trusted proxy, the address the
// proxy forwards (X-Forwarded-For read from the right). It is "" when the
// connection has no IP address. The headers are never read here, where anyone
// could write the address into the record.
func clientIP(ctx *azugo.Context) string {
	ip := ctx.IP()
	if ip == nil {
		return ""
	}

	return ip.String()
}
