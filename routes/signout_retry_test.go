package routes

import (
	"context"
	"testing"

	"github.com/go-make-bytes/authbyte/session/sessiontest"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// A sign-out that could not end every app session is not finished: it says so,
// keeps what it has left to end, and the next one ends it.

// twoApps is a browser signed in to two apps, over a store that can fail.
func twoApps(t *testing.T) (*faultStore, *azugo.TestApp, *sessiontest.Memory, *eventLog, *browser, []appIn) {
	t.Helper()

	var store *faultStore
	app, mem, events := sharedApp(t, nil, withFaults(&store))
	b := newBrowser(t, app)
	first := b.signIn(mem, "plain-card", plainReturn, annasCard)
	verifier, challenge := pkce()
	a := b.authorize("second-app", secondReturn, map[string][]string{"code_challenge": {challenge}})
	second := redeemed(t, app, mem, "second-app", secondReturn, codeAt(t, a, secondReturn), verifier)

	return store, app, mem, events, b, []appIn{first, second}
}

// live counts the apps whose session the store still holds.
func live(mem *sessiontest.Memory, apps []appIn) int {
	n := 0
	for _, a := range apps {
		if _, err := mem.LoadSession(context.Background(), a.sid); err == nil {
			n++
		}
	}

	return n
}

// listedApps is the shared session's list of app sessions.
func listedApps(t *testing.T, mem *sessiontest.Memory, id string) map[string]string {
	t.Helper()

	apps, err := mem.SharedApps(context.Background(), id)
	qt.Assert(t, qt.IsNil(err))

	return apps
}

// counts are the numbers of sessions the recorded ends of shared sessions name.
func counts(events *eventLog) []any {
	out := []any{}
	for _, ev := range events.sharedEnded() {
		out = append(out, ev.Attributes["sessions"])
	}

	return out
}

func TestASignOutThatLeftASessionIsFinishedByTheNext(t *testing.T) {
	for name, c := range map[string]struct {
		op string
		f  fault
		// left is how many app sessions are live after the first sign-out, and
		// recorded what the two sign-outs record.
		left     int
		recorded []any
	}{
		"one app session cannot be deleted":  {"DeleteSession", fault{nth: 1}, 1, []any{1, 1}},
		"a delete's reply is lost":           {"DeleteSession", fault{nth: 1, lost: true}, 0, []any{1}},
		"the list cannot be read":            {"SharedApps", fault{nth: 1}, 2, []any{0, 2}},
		"an ended session cannot be dropped": {"DropSharedApp", fault{nth: 1}, 0, []any{2}},
		"the record's removal gets no reply": {"EndShared", fault{nth: 1, lost: true}, 2, []any{2}},
	} {
		store, _, mem, events, b, apps := twoApps(t)
		id, cookie := b.id(), b.shared

		store.fail(c.op, c.f)
		a := b.logout()
		qt.Check(t, qt.Equals(a.status, fasthttp.StatusServiceUnavailable), qt.Commentf("%s: %s", name, a.body))
		qt.Check(t, qt.Equals(a.location, ""), qt.Commentf("%s", name))
		qt.Check(t, qt.StringContains(a.body, signOutUnfinished), qt.Commentf("%s", name))
		qt.Check(t, qt.Equals(b.shared, cookie), qt.Commentf("%s: the cookie stays", name))
		qt.Check(t, qt.Equals(live(mem, apps), c.left), qt.Commentf("%s", name))
		qt.Check(t, qt.IsTrue(len(listedApps(t, mem, id)) >= c.left), qt.Commentf("%s: what is left stays listed", name))

		store.heal()
		a = b.logout()
		qt.Check(t, qt.Equals(a.location, "https://plain.example/"), qt.Commentf("%s: %d %s", name, a.status, a.body))
		qt.Check(t, qt.Equals(b.shared, ""), qt.Commentf("%s", name))
		qt.Check(t, qt.HasLen(listedApps(t, mem, id), 0), qt.Commentf("%s", name))
		signedOut(t, mem, id, apps...)
		qt.Check(t, qt.ContentEquals(counts(events), c.recorded), qt.Commentf("%s", name))
	}
}

// Between the two sign-outs the browser's apps go on asking for a quiet sign-in.
// Nobody is signed in, and the cookie stays: it is what names the list left.
func TestAQuietAskDoesNotForgetAnUnfinishedSignOut(t *testing.T) {
	store, _, mem, _, b, apps := twoApps(t)
	id, cookie := b.id(), b.shared
	store.fail("DeleteSession", fault{})
	qt.Assert(t, qt.Equals(b.logout().status, fasthttp.StatusServiceUnavailable))
	store.heal()

	a := b.quiet("second-app", secondReturn)
	qt.Check(t, qt.StringContains(a.location, "error=login_required"), qt.Commentf("%s", a.body))
	qt.Check(t, qt.Equals(b.shared, cookie))

	// A store that cannot say whether anything is left keeps the cookie too.
	store.fail("SharedApps", fault{})
	b.quiet("second-app", secondReturn)
	qt.Check(t, qt.Equals(b.shared, cookie))
	store.heal()

	qt.Check(t, qt.Equals(b.logout().location, "https://plain.example/"))
	signedOut(t, mem, id, apps...)

	// With nothing left, a cookie that names no session is cleared as before.
	b.shared = cookie
	b.quiet("second-app", secondReturn)
	qt.Check(t, qt.Equals(b.shared, ""))
}

// A grant that cannot be removed renews nothing once its session is gone, so the
// sign-out is finished.
func TestASignOutWhoseGrantCannotBeRemovedIsFinished(t *testing.T) {
	store, _, mem, _, b, apps := twoApps(t)
	id := b.id()

	store.fail("DeleteRefresh", fault{})
	qt.Check(t, qt.Equals(b.logout().location, "https://plain.example/"))
	store.heal()
	qt.Check(t, qt.HasLen(listedApps(t, mem, id), 0))
	qt.Check(t, qt.Equals(live(mem, apps), 0))
	for _, a := range apps {
		qt.Check(t, qt.Equals(a.renews(), fasthttp.StatusUnauthorized), qt.Commentf("%s", a.client))
	}
}

// A sign-out of a shared session no app ever redeemed records one end; a second
// one of an ended session records none.
func TestASignOutWithNoAppsIsRecordedOnce(t *testing.T) {
	app, _, events := sharedApp(t, nil)
	b := newBrowser(t, app)
	p, _ := b.page("plain-card", plainReturn)
	b.card(p, annasCard)
	cookie := b.shared
	qt.Assert(t, qt.Not(qt.Equals(cookie, "")))

	qt.Check(t, qt.Equals(b.logout().location, "https://plain.example/"))
	qt.Check(t, qt.Equals(b.shared, ""))
	qt.Check(t, qt.ContentEquals(counts(events), []any{0}))

	again := b.copyOf(cookie)
	qt.Check(t, qt.Equals(again.logout().location, "https://plain.example/"))
	qt.Check(t, qt.Equals(again.shared, ""))
	qt.Check(t, qt.ContentEquals(counts(events), []any{0}))
}

// A redeem under way can write its app after the sign-out has read the list, in
// the same client's place: the sign-out ends what it read and does not drop the
// entry it did not end. The redeem itself then finds the session gone.
func TestAnEntryWrittenAfterTheListWasReadIsNotDropped(t *testing.T) {
	store, _, mem, _, b, apps := twoApps(t)
	id := b.id()
	sh, err := mem.LoadShared(context.Background(), id)
	qt.Assert(t, qt.IsNil(err))

	store.once(&store.after, "SharedApps", func() {
		_, err := mem.PutSharedApp(context.Background(), id, "second-app", "late-session", sh.ExpiresAt)
		qt.Check(t, qt.IsNil(err))
	})
	qt.Check(t, qt.Equals(b.logout().location, "https://plain.example/"))

	signedOut(t, mem, id, apps...)
	qt.Check(t, qt.Equals(listedApps(t, mem, id)["second-app"], "late-session"))
}
