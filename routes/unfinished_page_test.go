package routes

import (
	"encoding/json"
	"net/url"
	"testing"

	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// The page of a sign-in the service could not carry out says that, not that the
// link is one it does not know.

var unfinishedWords = map[string][2]string{
	"en": {
		"The sign-in did not finish",
		"The sign-in service cannot finish it right now. Go back to the app you came from and start again in a moment.",
	},
	"lv": {
		"Pieslēgšanās netika pabeigta",
		"Pieslēgšanās pakalpojums to šobrīd nevar pabeigt. Atgriezieties lietotnē, no kuras nācāt, un pēc brīža sāciet vēlreiz.",
	},
}

var unknownLinkWords = map[string][2]string{
	"en": {
		"This sign-in cannot start",
		"The link that brought you here is not one this sign-in knows. Go back to the app you came from and start again.",
	},
	"lv": {
		"Šo pieslēgšanos nevar sākt",
		"Saite, kas jūs šeit atveda, šai pieslēgšanai nav zināma. Atgriezieties lietotnē, no kuras nācāt, un sāciet vēlreiz.",
	},
}

func says(t *testing.T, a answer, status int, words [2]string, lang string) {
	t.Helper()

	qt.Check(t, qt.Equals(a.status, status), qt.Commentf("%s", lang))
	qt.Check(t, qt.StringContains(a.body, words[0]), qt.Commentf("%s", lang))
	qt.Check(t, qt.StringContains(a.body, words[1]), qt.Commentf("%s", lang))
}

func TestASignInThatCouldNotBeCarriedOutSaysSo(t *testing.T) {
	for lang, words := range unfinishedWords {
		store, _, _, _, b, _ := twoApps(t)
		p, _ := b.page("plain-card", plainReturn)
		tok, err := json.Marshal(map[string]string{"nonce": p.nonce, "origin": selfOriginInTests, "code": janissCard})
		qt.Assert(t, qt.IsNil(err))

		store.fail("EndShared", fault{})
		a := postCard(t, b.tc, p, p.state, string(tok), p.token, selfOriginInTests,
			b.sends(), b.tc.WithHeader("Accept-Language", lang))

		says(t, a, fasthttp.StatusServiceUnavailable, words, lang)
	}
}

func TestAPressThatCouldNotBeCarriedOutSaysSo(t *testing.T) {
	for lang, words := range unfinishedWords {
		d, tc := signedInApp(t)
		store := &unreadableShared{Memory: d.mem}
		d.core.SetSessionStore(store)
		page := shownFrom(d.ask(t, tc, aiAsk("v", nil)))
		qt.Assert(t, qt.Equals(page.status, fasthttp.StatusOK), qt.Commentf("%s", page.body))

		store.down = true
		a := got(t)(tc.PostForm(page.action, map[string]any{"way": assistantWay(annasFirst), "csrf": page.token},
			asBrowser(tc), tc.WithHeader("Origin", selfOriginInTests), tc.WithHeader("Accept-Language", lang)))

		says(t, a, fasthttp.StatusServiceUnavailable, words, lang)
	}
}

func TestARequestThatCannotBePlacedStillSaysSo(t *testing.T) {
	app, _, _ := sharedApp(t, nil)
	tc := app.TestClient()
	for lang, words := range unknownLinkWords {
		q := pageQuery("plain-card", plainReturn)
		q.Set("redirect_uri", "https://unknown.example/cb")
		a := got(t)(tc.Get("/authorize?"+url.Values(q).Encode(), asBrowser(tc), tc.WithHeader("Accept-Language", lang)))

		says(t, a, fasthttp.StatusBadRequest, words, lang)
	}
}

// Once the session is gone the grant renews nothing, so a grant that cannot be
// removed does not keep the other apps signed in: a sign-out tried again would
// find the session gone and end nothing more.
func TestARevokeThatCannotRemoveItsGrantStillEndsTheSharedSession(t *testing.T) {
	store, _, mem, _, b, apps := twoApps(t)
	old := b.id()
	store.fail("DeleteRefresh", fault{nth: 1})

	qt.Check(t, qt.Equals(apps[0].signsOut(), fasthttp.StatusOK))
	store.heal()
	qt.Check(t, qt.HasLen(mem.Keys("shared:"), 0))
	qt.Check(t, qt.HasLen(listedApps(t, mem, old), 0))
	qt.Check(t, qt.Equals(apps[1].renews(), fasthttp.StatusUnauthorized))
}
