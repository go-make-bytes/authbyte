package routes

import (
	"testing"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// untrustedPeer makes the test client's own connection one the service does not
// trust as a proxy. A test app trusts every peer until told otherwise.
func untrustedPeer(app *azugo.TestApp) {
	app.RouterOptions().Proxy.Clear()
}

// forwardedExchange exchanges a fresh sign-in's code with a proof naming
// address, sent with the forwarded headers given, and answers the status. A
// refused proof must leave the code unspent, so a refusal is followed by the
// same exchange with a proof for accepted, which has to pass.
func forwardedExchange(t *testing.T, untrusted bool, headers [][2]string, address, accepted string) int {
	t.Helper()

	app, mem := signInApp(t)
	if untrusted {
		untrustedPeer(app)
	}
	e := newEdge(t, app)
	e.headers = headers
	e.address = address

	in := seedSignIn(t, mem, "portal-spa", portalRedirect)
	status, body := e.exchange(in, "portal-spa", portalRedirect)
	if status != fasthttp.StatusOK {
		e.address = accepted
		again, answer := e.exchange(in, "portal-spa", portalRedirect)
		qt.Assert(t, qt.Equals(again, fasthttp.StatusOK), qt.Commentf("%s then %s", body["_raw"], answer["_raw"]))
	}

	return status
}

const ownAddress = "http://" + testHost

// Forwarded headers from a peer that is no trusted proxy change nothing: a proof
// has to name the address the request really came to.
func TestForwardedHeadersFromAnUntrustedPeerAreIgnored(t *testing.T) {
	forged := [][2]string{{"X-Forwarded-Proto", "https"}, {"X-Forwarded-Host", "elsewhere.example"}}

	qt.Check(t, qt.Equals(forwardedExchange(t, true, forged, ownAddress, ownAddress), fasthttp.StatusOK))
	qt.Check(t, qt.Equals(forwardedExchange(t, true, forged, "https://elsewhere.example", ownAddress), fasthttp.StatusUnauthorized))
}

// From a trusted proxy the forwarded address is the one a proof has to name: the
// first of several values, the scheme in any case.
func TestForwardedHeadersFromATrustedProxyNameTheAddress(t *testing.T) {
	forwarded := [][2]string{{"X-Forwarded-Proto", "HTTPS, http"}, {"X-Forwarded-Host", "public.example, inner.example"}}
	public := "https://public.example"

	qt.Check(t, qt.Equals(forwardedExchange(t, false, forwarded, public, public), fasthttp.StatusOK))
	qt.Check(t, qt.Equals(forwardedExchange(t, false, forwarded, ownAddress, public), fasthttp.StatusUnauthorized))
}

// A forwarded scheme other than http or https, and a forwarded host that is more
// than a host and port, are ignored even from a trusted proxy.
func TestAMalformedForwardedAddressIsIgnored(t *testing.T) {
	for _, host := range []string{"public.example/path", "user@public.example", "public.example:0", "[not-an-address]"} {
		headers := [][2]string{{"X-Forwarded-Proto", "ftp"}, {"X-Forwarded-Host", host}}

		qt.Check(t, qt.Equals(forwardedExchange(t, false, headers, ownAddress, ownAddress), fasthttp.StatusOK), qt.Commentf("%s", host))
	}
}

// recordedAddresses signs in once with a forged first X-Forwarded-For value and
// a last one a proxy would have added, and answers the client address of every
// security event recorded.
func recordedAddresses(t *testing.T, untrusted bool) []string {
	t.Helper()

	events := &eventLog{}
	app, mem := signInApp(t, recordingAudit(events))
	if untrusted {
		untrustedPeer(app)
	}
	e := newEdge(t, app)
	e.headers = [][2]string{{"X-Forwarded-For", "198.51.100.66, 203.0.113.9"}}
	signedIn(t, app, mem, e)

	events.mu.Lock()
	defer events.mu.Unlock()

	var out []string
	for _, ev := range events.events {
		out = append(out, ev.IP)
	}
	qt.Assert(t, qt.Not(qt.HasLen(out, 0)))

	return out
}

// The audit record's address is never what an untrusted peer says it is. The
// in-memory test connection has no IP address of its own.
func TestTheAuditedAddressIgnoresAnUntrustedPeersHeader(t *testing.T) {
	for _, ip := range recordedAddresses(t, true) {
		qt.Check(t, qt.Equals(ip, ""))
	}
}

// Behind a trusted proxy the audited address is the one the proxy added, the
// right-most, not one the client wrote before it.
func TestTheAuditedAddressIsTheOneATrustedProxyForwards(t *testing.T) {
	for _, ip := range recordedAddresses(t, false) {
		qt.Check(t, qt.Equals(ip, "203.0.113.9"))
	}
}
