package routes

import (
	"azugo.io/azugo"
	"github.com/valyala/fasthttp"
	"go.uber.org/zap"
)

// A refused token request answers the caller as little as before and says why in
// the log: one line, with a fixed word for the reason, another for the grant and
// the client's id when the registry knows it, and nothing of the person, the
// code, the token or the secret. A renewal keeps a message of its own.

const (
	renewalRefusedMessage = "a renewal was refused"
	tokenRefusedMessage   = "a token request was refused"
)

// Why a token request was refused.
const (
	// The request is not one this service can read.
	reasonRequest = "request"
	// The grant type is not one this service answers.
	reasonGrantType = "grant_type"
	// The client is unknown or did not prove itself.
	reasonClient = "client"
	// The DPoP proof was refused, or is for another key than the session's.
	reasonProof    = "proof"
	reasonOtherKey = "other_key"
	// No grant is kept for the token: it ran out, was signed out or ended, or
	// never existed.
	reasonUnknownToken = "unknown_token"
	// No code is kept: it ran out, was used, or never existed.
	reasonUnknownCode = "unknown_code"
	// The code or token was issued to another client, the code for another
	// redirect address, or the verifier is not the code's.
	reasonOtherClient  = "other_client"
	reasonRedirect     = "redirect"
	reasonVerifier     = "verifier"
	reasonSessionEnded = "session_ended"
	// An AI app's refresh token used a second time, or taken by another renewal
	// at the same moment.
	reasonReused = "reused"
	// An AI app named another resource than its own.
	reasonResource = "resource"
	// The person's assistant, or their membership, is no longer there, or a
	// service account's membership grants nothing toward the audience.
	reasonAssistant  = "assistant"
	reasonMembership = "membership"
	reasonNoRole     = "no_role"
	// The registry grants the client no such audience or scope.
	reasonNotGranted = "not_granted"
	// The exchange's subject token is not a live one of this service, may not be
	// acted for by this client, or names an AI app's connection that has ended.
	reasonSubjectToken = "subject_token"
	reasonDelegation   = "delegation"
	reasonConnection   = "connection"
	// The register, or the session store, could not answer.
	reasonRegister = "register"
	reasonStore    = "store"
	// Anything else answered with an error.
	reasonOther = "other"
)

// refusalKey is where a request keeps why it is being refused.
const refusalKey = "authbyte.token_refusal"

// refusing notes why the request is about to be refused; the line is written
// only for the token endpoint.
func refusing(ctx *azugo.Context, reason string) {
	ctx.SetUserValue(refusalKey, reason)
}

// grantWord is the grant as the log names it: a word of this service's own,
// never the caller's text.
func grantWord(grant string) string {
	switch grant {
	case "authorization_code", "client_credentials", "refresh_token":
		return grant
	case grantTokenExchange:
		return "token_exchange"
	}

	return "other"
}

// logRefusedToken writes the line of a token request answered with an error. The
// DPoP nonce challenge is a step of the protocol, not a refusal.
func (r *router) logRefusedToken(ctx *azugo.Context, grant string) {
	status := ctx.Response().StatusCode()
	if status < fasthttp.StatusBadRequest || len(ctx.Response().Header.Peek(headerDPoPNonce)) > 0 {
		return
	}

	reason, _ := ctx.UserValue(refusalKey).(string)
	switch {
	case reason != "":
	case status == fasthttp.StatusBadRequest || status == fasthttp.StatusUnprocessableEntity:
		// A field missing or unreadable is refused where it is read.
		reason = reasonRequest
	default:
		reason = reasonOther
	}

	message := tokenRefusedMessage
	if grant == "refresh_token" {
		message = renewalRefusedMessage
	}
	fields := []zap.Field{zap.String("reason", reason), zap.String("grant", grantWord(grant))}
	// The id as the request names it is the caller's own text: only a
	// registered one is written.
	if id, err := ctx.Form.StringOptional("client_id"); err == nil && id != nil && r.Registry().Registered(*id) {
		fields = append(fields, zap.String("client", *id))
	}
	ctx.Log().Info(message, fields...)
}
