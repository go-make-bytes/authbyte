package routes

import (
	"encoding/json"
	"net/url"
	"slices"
	"sync"
	"testing"

	"github.com/go-make-bytes/authbyte/rolebyte"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// datingResolver is a register that records, as the register does at a sign-in,
// the membership it dates: the one of the organisation named, or with none named
// the person's only one.
type datingResolver struct {
	steadyRegister

	mu    sync.Mutex
	dated []string
}

func (d *datingResolver) Memberships(_ *azugo.Context, _, tenant string) ([]rolebyte.Membership, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	held := func(m rolebyte.Membership) bool { return m.TenantID == tenant }
	switch {
	case tenant != "" && slices.ContainsFunc(d.memberships, held):
		d.dated = append(d.dated, tenant)
	case tenant == "" && len(d.memberships) == 1:
		d.dated = append(d.dated, d.memberships[0].TenantID)
	}

	return d.memberships, nil
}

func (d *datingResolver) take() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := d.dated
	d.dated = nil

	return out
}

// The check of a sign-in through the shared session tells the register the
// organisation the request names, so it dates that one and no other.
func TestASignInThroughTheSharedSessionDatesTheNamedOrganisation(t *testing.T) {
	for name, c := range map[string]struct {
		member []string
		named  string
		dated  []string
	}{
		"the named one, of two":         {[]string{orgA, orgB}, orgB, []string{orgB}},
		"one the person is not in":      {[]string{orgA}, orgB, nil},
		"none named, the person's one":  {[]string{orgA}, "", []string{orgA}},
		"not an organisation id at all": {[]string{orgA}, "not-a-company", nil},
	} {
		register := &datingResolver{steadyRegister: steadyRegister{memberships(c.member...)}}
		app, mem, _ := sharedApp(t, register)
		tc := app.TestClient()
		cardSignedIn(t, app, mem, tc, "plain-card", plainReturn, annasCard)
		register.take()

		extra := url.Values{}
		if c.named != "" {
			extra.Set("tenant", c.named)
		}
		a := authorizeIn(t, tc, "second-app", secondReturn, extra)
		qt.Assert(t, qt.Not(qt.Equals(codeAt(t, a, secondReturn), "")), qt.Commentf("%s: %d %s", name, a.status, a.body))
		qt.Check(t, qt.Equals(a.status/100, fasthttp.StatusFound/100), qt.Commentf("%s", name))
		// At once: before the code is redeemed.
		qt.Check(t, qt.DeepEquals(register.take(), c.dated), qt.Commentf("%s", name))
	}
}

// An organisation named in a shape no organisation id has is refused, and the
// check of it does not date the person's only membership.
func TestAMalformedOrganisationDatesNothingAtTheTokenIssue(t *testing.T) {
	register := &datingResolver{steadyRegister: steadyRegister{memberships(orgA)}}
	app, mem, _ := sharedApp(t, register)
	tc := app.TestClient()
	verifier, challenge := pkce()
	q := requestFor("plain-card", plainReturn, challenge)
	q.Set("tenant", "not-a-company")
	p := showCardPage(t, tc, q)
	b, _ := json.Marshal(map[string]string{"nonce": p.nonce, "origin": selfOriginInTests, "code": annasCard})
	a := postCard(t, tc, p, p.state, string(b), p.token, selfOriginInTests)
	code := codeAt(t, a, plainReturn)
	sessionOf(t, mem, code)
	register.take()

	status, body := newEdge(t, app).exchange(signIn{code: code, verifier: verifier}, "plain-card", plainReturn)
	qt.Check(t, qt.Equals(status, 403), qt.Commentf("%s", body["_raw"]))
	qt.Check(t, qt.StringContains(body["_raw"].(string), "err:membership:notMember"))
	qt.Check(t, qt.HasLen(register.take(), 0))
}
