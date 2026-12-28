package routes

import (
	"context"
	"testing"

	"github.com/go-make-bytes/authbyte/session/sessiontest"

	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// A sign-in in a browser gives it a new cookie, and the old one is all that
// names what an earlier shared session left listed. So a sign-in ends what is
// left first, and where it cannot, it is not made and the cookie stays.

// sessionCount is how many app sessions the store holds.
func sessionCount(mem *sessiontest.Memory) int { return len(mem.Keys("sess:")) }

// unfinishedSignOut leaves a browser whose sign-out ended no app session.
func unfinishedSignOut(t *testing.T, store *faultStore, b *browser) {
	t.Helper()

	store.fail("SharedApps", fault{})
	qt.Assert(t, qt.Equals(b.logout().status, fasthttp.StatusServiceUnavailable))
	store.heal()
}

func TestASignInAfterAnUnfinishedSignOutEndsWhatWasLeft(t *testing.T) {
	for name, card := range map[string]string{"another person": janissCard, "the same person": annasCard} {
		store, _, mem, _, b, apps := twoApps(t)
		old := b.id()
		unfinishedSignOut(t, store, b)
		qt.Assert(t, qt.Equals(live(mem, apps), 2), qt.Commentf("%s", name))

		next := b.signIn(mem, "plain-card", plainReturn, card)
		qt.Check(t, qt.Not(qt.Equals(b.id(), old)), qt.Commentf("%s", name))
		qt.Check(t, qt.HasLen(listedApps(t, mem, old), 0), qt.Commentf("%s", name))
		for _, a := range apps {
			a.ended(t, mem)
		}
		qt.Check(t, qt.Equals(next.renews(), fasthttp.StatusOK), qt.Commentf("%s", name))
	}
}

// refusedSignIn signs card in through the page with the store failing op, and
// requires it refused as an outage, with the browser's cookie as it was and no
// session made.
func refusedSignIn(t *testing.T, store *faultStore, mem *sessiontest.Memory, b *browser, card, op, what string) {
	t.Helper()

	p, _ := b.page("plain-card", plainReturn)
	cookie := b.shared
	sessions, shared := sessionCount(mem), len(mem.Keys("shared:"))

	store.fail(op, fault{})
	a := b.card(p, card)
	store.heal()

	qt.Check(t, qt.Equals(a.status, fasthttp.StatusServiceUnavailable), qt.Commentf("%s: %d %s", what, a.status, a.location))
	qt.Check(t, qt.Equals(a.location, ""), qt.Commentf("%s", what))
	qt.Check(t, qt.Equals(b.shared, cookie), qt.Commentf("%s: the cookie stays", what))
	qt.Check(t, qt.IsTrue(sessionCount(mem) <= sessions), qt.Commentf("%s: no session is left of it", what))
	qt.Check(t, qt.IsTrue(len(mem.Keys("shared:")) <= shared), qt.Commentf("%s: nor a shared session", what))
}

func TestASignInThatCannotEndWhatWasLeftIsNotMade(t *testing.T) {
	for _, op := range []string{"LoadShared", "SharedApps", "DeleteSession", "DropSharedApp"} {
		store, _, mem, _, b, apps := twoApps(t)
		old := b.id()
		unfinishedSignOut(t, store, b)

		refusedSignIn(t, store, mem, b, janissCard, op, op)

		b.signIn(mem, "plain-card", plainReturn, janissCard)
		qt.Check(t, qt.HasLen(listedApps(t, mem, old), 0), qt.Commentf("%s", op))
		for _, a := range apps {
			a.ended(t, mem)
		}
	}
}

func TestAnotherPersonsSignInThatCannotEndTheFirstIsNotMade(t *testing.T) {
	for _, op := range []string{"LoadShared", "EndShared", "SharedApps", "DeleteSession", "DropSharedApp"} {
		store, _, mem, _, b, apps := twoApps(t)
		old := b.id()

		refusedSignIn(t, store, mem, b, janissCard, op, op)

		b.signIn(mem, "plain-card", plainReturn, janissCard)
		qt.Check(t, qt.Not(qt.Equals(b.id(), old)), qt.Commentf("%s", op))
		qt.Check(t, qt.HasLen(listedApps(t, mem, old), 0), qt.Commentf("%s", op))
		for _, a := range apps {
			a.ended(t, mem)
		}
	}
}

// The same person's sign-in joins their shared session; one that finds it signed
// out meanwhile ends what that sign-out left before it makes a new one.
func TestASignInThatFindsItsSessionSignedOutEndsWhatWasLeft(t *testing.T) {
	for name, op := range map[string]string{"ended": "", "cannot be ended": "DeleteSession"} {
		store, _, mem, _, b, apps := twoApps(t)
		old := b.id()
		p, _ := b.page("plain-card", plainReturn)
		cookie := b.shared
		store.once(&store.before, "ReplaceShared", func() {
			qt.Check(t, qt.IsNil(mem.EndShared(context.Background(), old)))
		})
		if op != "" {
			store.fail(op, fault{})
		}

		a := b.card(p, annasCard)
		store.heal()
		if op != "" {
			qt.Check(t, qt.Equals(a.status, fasthttp.StatusServiceUnavailable), qt.Commentf("%s", name))
			qt.Check(t, qt.Equals(b.shared, cookie), qt.Commentf("%s", name))
			qt.Check(t, qt.Equals(b.logout().location, "https://plain.example/"), qt.Commentf("%s", name))
		} else {
			qt.Check(t, qt.Not(qt.Equals(codeAt(t, a, plainReturn), "")), qt.Commentf("%s: %d %s", name, a.status, a.body))
			qt.Check(t, qt.Not(qt.Equals(b.id(), old)), qt.Commentf("%s", name))
		}
		qt.Check(t, qt.HasLen(listedApps(t, mem, old), 0), qt.Commentf("%s", name))
		for _, a := range apps {
			a.ended(t, mem)
		}
	}
}

// Two sign-outs at once record each app session once between them.
func TestTwoSignOutsAtOnceCountEachSessionOnce(t *testing.T) {
	for _, op := range []string{"SharedApps", "LoadSession", "DeleteSession"} {
		store, _, mem, events, b, apps := twoApps(t)
		other := b.copyOf(b.shared)
		store.once(&store.after, op, func() { other.logout() })
		qt.Check(t, qt.Equals(b.logout().location, "https://plain.example/"), qt.Commentf("%s", op))

		total := 0
		for _, n := range counts(events) {
			total += n.(int)
		}
		qt.Check(t, qt.Equals(total, len(apps)), qt.Commentf("%s: %v", op, counts(events)))
		qt.Check(t, qt.Equals(live(mem, apps), 0), qt.Commentf("%s", op))
	}
}

// The browser signs out while an app's own sign-out is ending its session: that
// session is ended once and counted once.
func TestASignOutThatLandsInARevokeCountsNothingTwice(t *testing.T) {
	store, _, mem, events, b, apps := twoApps(t)
	store.once(&store.before, "DeleteSession", func() { b.logout() })
	qt.Check(t, qt.Equals(apps[0].signsOut(), fasthttp.StatusOK))

	total := 0
	for _, n := range counts(events) {
		total += n.(int)
	}
	qt.Check(t, qt.Equals(total, len(apps)), qt.Commentf("%v", counts(events)))
	qt.Check(t, qt.Equals(live(mem, apps), 0))
}
