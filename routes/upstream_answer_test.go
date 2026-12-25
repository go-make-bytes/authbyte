package routes

import (
	"testing"

	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// A provider that answers a code exchange 200 with no token is the provider's
// failure, not this service's: the sign-in ends 502 and userinfo is never asked.
func TestATokenAnswerWithoutATokenIsAnUpstreamFailure(t *testing.T) {
	d := twoLaneApp(t)

	for _, body := range []string{"", "<html></html>", `{}`, `{"access_token":"","token_type":"Bearer"}`} {
		d.lanes.entra.mu.Lock()
		d.lanes.entra.tokens = &body
		d.lanes.entra.mu.Unlock()

		a := d.signInByEntra(t, d.app.TestClient(), "entra-only", entraReturn, "oid-1")
		qt.Check(t, qt.Equals(a.status, fasthttp.StatusBadGateway), qt.Commentf("%q: %s", body, a.body))
		qt.Check(t, qt.StringContains(a.body, "err:upstream:unavailable"), qt.Commentf("%q", body))
		qt.Check(t, qt.Equals(a.location, ""))
	}
	qt.Check(t, qt.Equals(d.people.count(), 0))
}
