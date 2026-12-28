package routes

import (
	"context"
	"net/url"
	"testing"

	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// An AI app's refresh token is good once, and a renewal that could not be made
// leaves it good: the app is told to try again, and trying again works.

// faultyApp is a connected AI app over a store that can fail: its deployment,
// the store and its refresh token.
func faultyApp(t *testing.T) (*aiDeployment, *faultStore, string) {
	t.Helper()

	d := aiApp(t)
	token := d.connected(t)["refresh_token"].(string)
	store := newFaultStore(d.mem)
	d.core.SetSessionStore(store)

	return d, store, token
}

// renewal is one refresh with token: the status and the new token.
func (d *aiDeployment) renewal(t *testing.T, token string) (int, string, map[string]any) {
	t.Helper()

	status, out := tokenAt(t, d, "/token", appRefreshForm(token))
	next, _ := out["refresh_token"].(string)

	return status, next, out
}

// gone requires that token renews nothing.
func (d *aiDeployment) gone(t *testing.T, token, what string) {
	t.Helper()

	status, _, out := d.renewal(t, token)
	qt.Check(t, qt.Equals(status, fasthttp.StatusBadRequest), qt.Commentf("%s", what))
	qt.Check(t, qt.Equals(out["error"], any("invalid_grant")), qt.Commentf("%s", what))
}

// goesOn requires that token renews, and the token it answers too.
func (d *aiDeployment) goesOn(t *testing.T, token, what string) string {
	t.Helper()

	status, next, out := d.renewal(t, token)
	qt.Assert(t, qt.Equals(status, fasthttp.StatusOK), qt.Commentf("%s: %v", what, out))
	status, after, out := d.renewal(t, next)
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK), qt.Commentf("%s: the new token: %v", what, out))

	return after
}

func TestARenewalTheStoreCannotMakeCanBeTriedAgain(t *testing.T) {
	for name, c := range map[string]struct {
		op string
		f  fault
	}{
		"the next grant is not written": {"SaveRefresh", fault{nth: 1}},
		"its reply is lost":             {"SaveRefresh", fault{nth: 1, lost: true}},
		"the token is not marked used":  {"RotateRefresh", fault{nth: 1}},
	} {
		d, store, token := faultyApp(t)

		store.fail(c.op, c.f)
		status, _, out := d.renewal(t, token)
		unavailable(t, status, out["_status_text"].(string), name)

		store.heal()
		d.goesOn(t, token, name)
	}
}

// The session's note of its current grant serves only to clean up: a renewal
// that has marked its token used is answered though the note cannot be written.
func TestARenewalIsAnsweredThoughItsSessionCannotBeWritten(t *testing.T) {
	for name, f := range map[string]fault{
		"the session is not written": {},
		"the write's reply is lost":  {lost: true},
	} {
		d, store, token := faultyApp(t)

		store.fail("ReplaceSession", f)
		status, next, out := d.renewal(t, token)
		qt.Assert(t, qt.Equals(status, fasthttp.StatusOK), qt.Commentf("%s: %v", name, out))
		qt.Check(t, qt.Not(qt.Equals(next, "")))

		store.heal()
		last := d.goesOn(t, next, name)

		// Disconnecting still ends it.
		status, _ = tokenAt(t, d, "/revoke", url.Values{"token": {last}, "client_id": {aiClient}})
		qt.Check(t, qt.Equals(status, fasthttp.StatusOK), qt.Commentf("%s", name))
		d.gone(t, last, name+": disconnected")

		// The used token, presented again, still ends a connection.
		other := d.connected(t)["refresh_token"].(string)
		store.fail("ReplaceSession", f)
		_, next, _ = d.renewal(t, other)
		store.heal()
		d.gone(t, other, name+": used again")
		d.gone(t, next, name+": its successor")
	}
}

// A token marked used by a write whose reply never came counts as used: trying
// again ends the connection, so that a spent token is never brought back.
func TestARenewalWhoseCommitReplyIsLostEndsTheConnectionOnRetry(t *testing.T) {
	d, store, token := faultyApp(t)
	sessions := len(d.mem.Keys("sess:"))

	store.fail("RotateRefresh", fault{nth: 1, lost: true})
	status, _, out := d.renewal(t, token)
	unavailable(t, status, out["_status_text"].(string), "lost")

	store.heal()
	d.gone(t, token, "the retry")
	qt.Check(t, qt.Equals(len(d.mem.Keys("sess:")), sessions-1), qt.Commentf("the connection ended"))
}

// Of two renewals with one token, the one that marks it second finds it used:
// the connection ends, and the first's new token renews nothing.
func TestARenewalOvertakenByAnotherEndsTheConnection(t *testing.T) {
	d, store, token := faultyApp(t)

	var first string
	store.once(&store.before, "RotateRefresh", func() {
		var status int
		status, first, _ = d.renewal(t, token)
		qt.Check(t, qt.Equals(status, fasthttp.StatusOK))
	})
	d.gone(t, token, "the overtaken renewal")
	qt.Assert(t, qt.Not(qt.Equals(first, "")))
	d.gone(t, first, "the other's token")
}

// A grant removed, or a connection ended, while a renewal was under way refuses
// it: nothing is brought back.
func TestARenewalOfWhatEndedMeanwhileIsRefused(t *testing.T) {
	d, store, token := faultyApp(t)
	sessions := len(d.mem.Keys("sess:"))
	store.once(&store.before, "RotateRefresh", func() {
		qt.Check(t, qt.IsNil(d.mem.DeleteRefresh(context.Background(), refreshKey(token))))
	})
	d.gone(t, token, "the grant was removed")
	qt.Check(t, qt.Equals(len(d.mem.Keys("sess:")), sessions), qt.Commentf("the connection is not ended"))
	_, err := d.mem.LoadRefresh(context.Background(), refreshKey(token))
	qt.Check(t, qt.IsNotNil(err), qt.Commentf("the grant stays removed"))

	d, store, token = faultyApp(t)
	grant, err := d.mem.LoadRefresh(context.Background(), refreshKey(token))
	qt.Assert(t, qt.IsNil(err))
	store.once(&store.after, "RotateRefresh", func() {
		qt.Check(t, qt.IsNil(d.mem.DeleteSession(context.Background(), grant.SessionID)))
	})
	d.gone(t, token, "the connection ended")
	_, err = d.mem.LoadSession(context.Background(), grant.SessionID)
	qt.Check(t, qt.IsNotNil(err), qt.Commentf("the session stays ended"))
}
