package routes

import (
	"testing"

	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// A sign-in provider that cannot be reached, does not answer, answers with a
// server error or with something that cannot be read, or cannot serve the keys
// its ID token is checked with, is the provider's failure: the sign-in ends 502
// and no failed sign-in of the person is recorded. A token that does not verify
// stays the person's refused sign-in, and a refusal the provider states itself
// (an HTTP 400 or 401) is answered as before.
func TestAProvidersFaultIsNotThePersonsFailedSignIn(t *testing.T) {
	const upstreamGone = `"code":"err:upstream:unavailable"`
	page := "<html></html>"

	for _, c := range []struct {
		name     string
		fault    func(*standIn)
		status   int
		code     string
		recorded int // failed sign-ins
	}{
		{"no connection", func(s *standIn) {
			_ = s.srv.Listener.Close()
			s.srv.CloseClientConnections()
		}, fasthttp.StatusBadGateway, upstreamGone, 0},
		// Takes as long as the connector waits for a provider.
		{"no answer", func(s *standIn) { s.silent = "/token" }, fasthttp.StatusBadGateway, upstreamGone, 0},
		{"token endpoint 500", func(s *standIn) { s.tokenStatus = 500 }, fasthttp.StatusBadGateway, upstreamGone, 0},
		{"token endpoint 429", func(s *standIn) { s.tokenStatus = 429 }, fasthttp.StatusBadGateway, upstreamGone, 0},
		{"token answer unreadable", func(s *standIn) { s.tokens = &page }, fasthttp.StatusBadGateway, upstreamGone, 0},
		{"userinfo 503", func(s *standIn) { s.userinfoStatus = 503 }, fasthttp.StatusBadGateway, upstreamGone, 0},
		{"userinfo unreadable", func(s *standIn) { s.userinfo = page }, fasthttp.StatusBadGateway, upstreamGone, 0},
		{"keys cannot be fetched", func(s *standIn) { s.keysStatus = 500 }, fasthttp.StatusBadGateway, upstreamGone, 0},
		{"the code is refused", func(s *standIn) { s.tokenStatus = 400 }, fasthttp.StatusInternalServerError, `"code":"err:internal:unexpected"`, 0},
		{"userinfo refuses the token", func(s *standIn) { s.userinfoStatus = 401 }, fasthttp.StatusInternalServerError, `"code":"err:internal:unexpected"`, 0},
		{"bad signature", func(s *standIn) { s.signWith = newStandIn(t, true).key }, fasthttp.StatusUnauthorized, `"code":"err:request:unauthorized"`, 1},
	} {
		d := twoLaneApp(t)
		tc := d.app.TestClient()
		_, state := d.startDirect(t, tc, "entra-only", entraReturn, "upstream", nil)
		d.lanes.entra.answer(directoryUserinfo("oid-1"))
		d.lanes.entra.expect(d.flowOf(t, state).Nonce, "oid-1")
		d.lanes.entra.mu.Lock()
		c.fault(d.lanes.entra)
		d.lanes.entra.mu.Unlock()

		a := complete(t, tc, entraPath, state)
		qt.Check(t, qt.Equals(a.status, c.status), qt.Commentf("%s: %s", c.name, a.body))
		qt.Check(t, qt.StringContains(a.body, c.code), qt.Commentf("%s", c.name))
		qt.Check(t, qt.Equals(a.location, ""), qt.Commentf("%s", c.name))
		qt.Check(t, qt.HasLen(d.events.failures(), c.recorded), qt.Commentf("%s: %q", c.name, d.events.failures()))
		qt.Check(t, qt.HasLen(d.events.successes(), 0), qt.Commentf("%s", c.name))
		qt.Check(t, qt.Equals(d.people.count(), 0), qt.Commentf("%s", c.name))
	}
}
