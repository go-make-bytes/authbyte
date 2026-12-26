package routes

import (
	"azugo.io/azugo"
	"github.com/valyala/fasthttp"
	"go.uber.org/zap"
)

// A refused renewal answers the caller as little as before and says why in the
// log: one line, with a fixed word and the client's id when the registry knows
// it, and nothing of the person or the token.

const renewalRefusedMessage = "a renewal was refused"

// Why a renewal was refused.
const (
	// The request is not a renewal this service can read.
	reasonRequest = "request"
	// The client is unknown or did not prove itself.
	reasonClient = "client"
	// The DPoP proof was refused, or is for another key than the session's.
	reasonProof    = "proof"
	reasonOtherKey = "other_key"
	// No grant is kept for the token: it ran out, was signed out or ended, or
	// never existed.
	reasonUnknownToken = "unknown_token"
	reasonOtherClient  = "other_client"
	reasonSessionEnded = "session_ended"
	// An AI app's refresh token used a second time, or taken by another renewal
	// at the same moment.
	reasonReused = "reused"
	// An AI app named another resource than its own.
	reasonResource = "resource"
	// The person's assistant, or their membership, is no longer there.
	reasonAssistant  = "assistant"
	reasonMembership = "membership"
	// The register, or the session store, could not answer.
	reasonRegister = "register"
	reasonStore    = "store"
	// Anything else answered with an error.
	reasonOther = "other"
)

// refusalKey is where a request keeps why its renewal is being refused.
const refusalKey = "authbyte.renewal_refusal"

// refusing notes why the request is about to be refused; the line is written
// only for a renewal.
func refusing(ctx *azugo.Context, reason string) {
	ctx.SetUserValue(refusalKey, reason)
}

// logRefusedRenewal writes the line of a renewal answered with an error. The
// DPoP nonce challenge is a step of the protocol, not a refusal.
func (r *router) logRefusedRenewal(ctx *azugo.Context, clientID string) {
	if ctx.Response().StatusCode() < fasthttp.StatusBadRequest ||
		len(ctx.Response().Header.Peek(headerDPoPNonce)) > 0 {
		return
	}

	reason, _ := ctx.UserValue(refusalKey).(string)
	if reason == "" {
		reason = reasonOther
	}
	fields := []zap.Field{zap.String("reason", reason)}
	// The id as the request names it is the caller's own text: only a
	// registered one is written.
	if c, ok := r.Registry().SignInClient(clientID); ok {
		fields = append(fields, zap.String("client", c.ClientID))
	}
	ctx.Log().Info(renewalRefusedMessage, fields...)
}
