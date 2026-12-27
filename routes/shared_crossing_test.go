package routes

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	authbytecore "github.com/go-make-bytes/authbyte"
	"github.com/go-make-bytes/authbyte/identity"
	"github.com/go-make-bytes/authbyte/session"
	"github.com/go-make-bytes/authbyte/session/sessiontest"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// browser keeps the shared session's cookie as a browser does: what an answer
// sets it holds, what an answer clears it forgets, and it sends what it holds
// with every request.
type browser struct {
	t      *testing.T
	app    *azugo.TestApp
	tc     *azugo.TestClient
	shared string
}

func newBrowser(t *testing.T, app *azugo.TestApp) *browser {
	t.Helper()

	return &browser{t: t, app: app, tc: app.TestClient()}
}

// copyOf is another browser holding the same cookie, as two answers crossing
// leave one with an older value.
func (b *browser) copyOf(cookie string) *browser {
	other := newBrowser(b.t, b.app)
	other.shared = cookie

	return other
}

func (b *browser) take(a answer) answer {
	if clears(a.cookies, sharedCookie) {
		b.shared = ""

		return a
	}
	for _, c := range a.cookies {
		if v, ok := strings.CutPrefix(c, sharedCookie+"="); ok {
			b.shared, _, _ = strings.Cut(v, ";")
		}
	}

	return a
}

func (b *browser) sends() azugo.TestClientOption { return b.tc.WithCookie(sharedCookie, b.shared) }

// id is the shared session the held cookie names.
func (b *browser) id() string {
	id, _, _ := strings.Cut(b.shared, ".")

	return id
}

func (b *browser) authorize(client, back string, extra url.Values) answer {
	b.t.Helper()

	return b.take(authorizeIn(b.t, b.tc, client, back, extra, b.sends()))
}

func (b *browser) quiet(client, back string) answer {
	b.t.Helper()

	return b.authorize(client, back, url.Values{"prompt": {"none"}})
}

// page opens the sign-in page for a sign-in the client asked to be made anew,
// so that a browser already signed in is shown it too.
func (b *browser) page(client, back string) (cardPage, string) {
	b.t.Helper()

	verifier, challenge := pkce()
	q := requestFor(client, back, challenge)
	q.Set("prompt", "login")
	p := showCardPage(b.t, b.tc, q, b.sends())
	qt.Assert(b.t, qt.Equals(p.status, fasthttp.StatusOK), qt.Commentf("%s", p.body))
	b.take(answer{cookies: p.cookies})

	return p, verifier
}

// card answers the page p with code's card.
func (b *browser) card(p cardPage, code string) answer {
	b.t.Helper()

	tok, _ := json.Marshal(map[string]string{"nonce": p.nonce, "origin": selfOriginInTests, "code": code})

	return b.take(postCard(b.t, b.tc, p, p.state, string(tok), p.token, selfOriginInTests, b.sends()))
}

// signIn is a sign-in of code's person through client, its app session redeemed.
func (b *browser) signIn(mem *sessiontest.Memory, client, back, code string) appIn {
	b.t.Helper()

	p, verifier := b.page(client, back)

	return redeemed(b.t, b.app, mem, client, back, codeAt(b.t, b.card(p, code), back), verifier)
}

func (b *browser) logout() answer {
	b.t.Helper()

	return b.take(got(b.t)(b.tc.Get("/logout?client_id=plain-card&redirect_uri="+url.QueryEscape("https://plain.example/"),
		asBrowser(b.tc), b.sends())))
}

// replaced is a browser left with a cookie whose secret a second sign-in has
// replaced, and the two apps signed in.
func replaced(t *testing.T, app *azugo.TestApp, mem *sessiontest.Memory) (b *browser, first, second appIn) {
	t.Helper()

	own := newBrowser(t, app)
	first = own.signIn(mem, "plain-card", plainReturn, annasCard)
	older := own.shared
	second = own.signIn(mem, "second-app", secondReturn, annasCard)
	qt.Assert(t, qt.Not(qt.Equals(own.shared, older)))

	return own.copyOf(older), first, second
}

func signedOut(t *testing.T, mem *sessiontest.Memory, id string, apps ...appIn) {
	t.Helper()

	_, err := mem.LoadShared(context.Background(), id)
	qt.Check(t, qt.ErrorIs(err, session.ErrNotFound))
	for _, a := range apps {
		a.ended(t, mem)
	}
}

// A quiet ask carrying a replaced secret is not answered and leaves the cookie,
// so the sign-out that follows still ends everything.
func TestAQuietAskThenASignOutWithAReplacedSecret(t *testing.T) {
	app, mem, events := sharedApp(t, nil)
	b, first, second := replaced(t, app, mem)
	id, cookie := b.id(), b.shared

	code := errorAt(t, b.quiet("second-app", secondReturn).location)
	qt.Check(t, qt.Equals(code, "login_required"))
	qt.Check(t, qt.Equals(b.shared, cookie))

	a := b.logout()
	qt.Check(t, qt.Equals(a.location, "https://plain.example/"))
	qt.Check(t, qt.Equals(b.shared, ""))
	signedOut(t, mem, id, first, second)
	qt.Check(t, qt.HasLen(events.sharedEnded(), 1))
}

// A sign-in of the same person carrying a replaced secret joins the session the
// cookie names and gets the current secret, so one sign-out ends every app.
func TestASignInWithAReplacedSecretJoinsTheSharedSession(t *testing.T) {
	app, mem, events := sharedApp(t, nil)
	b, first, second := replaced(t, app, mem)
	id, older := b.id(), b.shared

	third := b.signIn(mem, "needs-code", codeReturn, annasCard)
	qt.Check(t, qt.Equals(b.id(), id))
	qt.Check(t, qt.Not(qt.Equals(b.shared, older)))
	qt.Check(t, qt.HasLen(mem.Keys("shared:"), 1))
	a := b.copyOf(b.shared).authorize("second-app", secondReturn, nil)
	qt.Check(t, qt.Not(qt.Equals(codeAt(t, a, secondReturn), "")), qt.Commentf("the new secret is current"))

	b.logout()
	signedOut(t, mem, id, first, second, third)
	qt.Assert(t, qt.HasLen(events.sharedEnded(), 1))
}

// pairStore holds the first two writes of the shared session until both are
// there, so that both sign-ins have read it before either writes.
type pairStore struct {
	*sessiontest.Memory

	mu    sync.Mutex
	armed bool
	n     int
	both  chan struct{}
}

func (s *pairStore) ReplaceShared(ctx context.Context, id string, sh *session.Shared) error {
	s.mu.Lock()
	armed := s.armed
	if armed {
		if s.n++; s.n == 2 {
			close(s.both)
		}
	}
	s.mu.Unlock()
	if armed {
		select {
		case <-s.both:
		case <-time.After(3 * time.Second):
		}
	}

	return s.Memory.ReplaceShared(ctx, id, sh)
}

// Two sign-ins at the same moment: whichever answer the browser keeps, its
// sign-out ends both apps.
func TestTwoSignInsAtOnceAreSignedOutTogether(t *testing.T) {
	for kept := range 2 {
		var ps *pairStore
		app, mem, _ := sharedApp(t, nil, func(a *authbytecore.App) {
			ps = &pairStore{Memory: a.Session().(*sessiontest.Memory), both: make(chan struct{})}
			a.SetSessionStore(ps)
		})
		b := newBrowser(t, app)
		b.card(func() cardPage { p, _ := b.page("sso-off", offReturn); return p }(), annasCard)
		id, before := b.id(), b.shared

		type tab struct {
			client, back, verifier string
			page                   cardPage
			b                      *browser
			answer                 answer
		}
		tabs := []*tab{{client: "plain-card", back: plainReturn}, {client: "second-app", back: secondReturn}}
		for _, one := range tabs {
			// A client of its own for each: a test client is not for two requests at
			// once, and both hold the same sign-in cookie.
			one.b = &browser{t: t, app: app, tc: app.TestClient(), shared: before}
			one.page, one.verifier = one.b.page(one.client, one.back)
		}
		ps.mu.Lock()
		ps.armed = true
		ps.mu.Unlock()
		var wg sync.WaitGroup
		for _, one := range tabs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				one.answer = one.b.card(one.page, annasCard)
			}()
		}
		wg.Wait()
		ps.mu.Lock()
		ps.armed = false
		ps.mu.Unlock()
		qt.Assert(t, qt.Equals(ps.n, 2))

		var apps []appIn
		for _, one := range tabs {
			apps = append(apps, redeemed(t, app, mem, one.client, one.back, codeAt(t, one.answer, one.back), one.verifier))
		}
		end := tabs[kept].b
		qt.Check(t, qt.Equals(end.id(), id), qt.Commentf("kept %d", kept))
		end.quiet("second-app", secondReturn)
		end.logout()
		signedOut(t, mem, id, apps...)
	}
}

// A sign-in that left the browser before the one before it was answered carries
// the older cookie, and joins the same shared session.
func TestCrossingSignInsShareOneSession(t *testing.T) {
	for _, kept := range []int{1, 2} {
		app, mem, _ := sharedApp(t, nil)
		tc, first, second, cookies := twoSignIns(t, app, mem, true)
		b := &browser{t: t, app: app, tc: tc, shared: cookies[kept]}
		qt.Check(t, qt.HasLen(mem.Keys("shared:"), 1), qt.Commentf("kept %d", kept))
		id := b.id()
		b.logout()
		signedOut(t, mem, id, first, second)
	}
}

// A replaced secret alone signs nobody in, by any way of asking, and no answer
// clears it: it still names the session to end.
func TestAReplacedSecretNeverSignsIn(t *testing.T) {
	app, mem, events := sharedApp(t, nil)
	b, first, _ := replaced(t, app, mem)
	cookie := b.shared

	for name, extra := range map[string]url.Values{
		"no prompt":      nil,
		"prompt none":    {"prompt": {"none"}},
		"the way named":  {"acr_values": {identity.LoginWebEID}},
		"max_age":        {"max_age": {"3600"}},
		"a named tenant": {"tenant": {orgA}},
	} {
		for _, client := range [][2]string{{"second-app", secondReturn}, {"plain-card", plainReturn}} {
			a := b.authorize(client[0], client[1], extra)
			qt.Check(t, qt.Equals(codeAt(t, a, client[1]), ""), qt.Commentf("%s %s", name, client[0]))
			qt.Check(t, qt.Equals(b.shared, cookie), qt.Commentf("%s %s: %v", name, client[0], a.cookies))
		}
	}
	q := pageQuery("second-app", secondReturn)
	a := b.take(got(t)(b.tc.PostForm("/authorize", formOf(q), asBrowser(b.tc), b.sends(),
		b.tc.WithCookie(signInCookie, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))))
	qt.Check(t, qt.Equals(codeAt(t, a, secondReturn), ""), qt.Commentf("posted"))
	qt.Check(t, qt.Equals(b.shared, cookie))
	qt.Check(t, qt.Equals(first.renews(), fasthttp.StatusOK))
	qt.Check(t, qt.HasLen(events.sharedEnded(), 0))
}

// A cookie naming nothing the service holds ends nothing, and is cleared.
func TestACookieNamingNoSessionSignsNothingOut(t *testing.T) {
	app, mem, events := sharedApp(t, nil)
	b, first, _ := replaced(t, app, mem)

	other := b.copyOf(randomToken(sharedIDBytes) + "." + randomToken(sharedSecretBytes))
	other.logout()
	qt.Check(t, qt.Equals(other.shared, ""))
	qt.Check(t, qt.Equals(first.renews(), fasthttp.StatusOK))
	qt.Check(t, qt.HasLen(events.sharedEnded(), 0))
}

// Another person signing in with a cookie whose secret was replaced ends the
// shared session it names, as one with its current secret does.
func TestAnotherPersonEndsTheSharedSessionAReplacedSecretNames(t *testing.T) {
	app, mem, events := sharedApp(t, nil)
	b, first, second := replaced(t, app, mem)
	id, older := b.id(), b.shared

	b.signIn(mem, "sso-off", offReturn, janissCard)
	signedOut(t, mem, id, first, second)
	ended := events.sharedEvents("shared_session_ended")
	qt.Assert(t, qt.HasLen(ended, 1))
	qt.Check(t, qt.Equals(ended[0]["reason"], endedAnotherPerson))

	// Anna's sign-out is no part of Jānis's session.
	janis := b.id()
	b.copyOf(older).logout()
	_, err := mem.LoadShared(context.Background(), janis)
	qt.Check(t, qt.IsNil(err))
}

// The assistant's page and the choice made on it take the current secret alone.
func TestAReplacedSecretNeverConnectsAnAssistant(t *testing.T) {
	d := aiApp(t)
	b := &browser{t: t, app: d.app, tc: d.app.TestClient()}
	d.signInAs(t, b.tc, annasOID, aiAsk(randomToken(32), nil))
	older := b.tc.Cookies()[sharedCookie]
	page := d.signInAs(t, b.tc, annasOID, aiAsk(randomToken(32), url.Values{"prompt": {"login"}}))
	qt.Assert(t, qt.Not(qt.Equals(b.tc.Cookies()[sharedCookie], older)))
	b.shared = older

	a := b.take(got(t)(b.tc.Get("/authorize?"+aiAsk(randomToken(32), nil).Encode(), asBrowser(b.tc), b.sends())))
	qt.Check(t, qt.Equals(a.status, fasthttp.StatusFound), qt.Commentf("to the provider, not the page: %s", a.body))
	qt.Check(t, qt.Equals(b.shared, older))

	a = b.take(got(t)(b.tc.PostForm(page.action, map[string]any{"way": assistantWay(annasFirst), "csrf": page.token},
		asBrowser(b.tc), b.tc.WithHeader("Origin", selfOriginInTests), b.sends())))
	qt.Check(t, qt.Equals(a.status, fasthttp.StatusUnauthorized), qt.Commentf("%s %s", a.location, a.body))
	qt.Check(t, qt.Equals(b.shared, older))
	qt.Check(t, qt.Equals(codesIn(d), 0))
}

// askedAgain is a card sign-in of code that the client asked to be made anew,
// so that the page is shown to a browser already signed in, with its app
// session redeemed.
func askedAgain(t *testing.T, app *azugo.TestApp, mem *sessiontest.Memory, tc *azugo.TestClient, client, redirectURI, code string, opts ...azugo.TestClientOption) appIn {
	t.Helper()

	verifier, challenge := pkce()
	q := requestFor(client, redirectURI, challenge)
	q.Set("prompt", "login")
	p := showCardPage(t, tc, q, opts...)
	qt.Assert(t, qt.Equals(p.status, fasthttp.StatusOK), qt.Commentf("%s", p.body))
	b, _ := json.Marshal(map[string]string{"nonce": p.nonce, "origin": selfOriginInTests, "code": code})
	a := postCard(t, tc, p, p.state, string(b), p.token, selfOriginInTests, opts...)

	return redeemed(t, app, mem, client, redirectURI, codeAt(t, a, redirectURI), verifier)
}

// twoSignIns are two sign-ins of one person in one browser after an earlier one,
// each with its app session: the cookie the browser held after each. Where
// crossed, the second left the browser before the first's answer reached it,
// so it carried the cookie from before the first.
func twoSignIns(t *testing.T, app *azugo.TestApp, mem *sessiontest.Memory, crossed bool) (tc *azugo.TestClient, first, second appIn, cookies [3]string) {
	t.Helper()

	tc = app.TestClient()
	signInByCard(t, tc, "sso-off", offReturn, annasCard)
	cookies[0] = tc.Cookies()[sharedCookie]
	first = askedAgain(t, app, mem, tc, "plain-card", plainReturn, annasCard)
	cookies[1] = tc.Cookies()[sharedCookie]

	var opts []azugo.TestClientOption
	if crossed {
		opts = append(opts, tc.WithCookie(sharedCookie, cookies[0]))
	}
	second = askedAgain(t, app, mem, tc, "second-app", secondReturn, annasCard, opts...)
	cookies[2] = tc.Cookies()[sharedCookie]

	return tc, first, second, cookies
}
