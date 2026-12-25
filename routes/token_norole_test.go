package routes

import (
	"net/url"
	"testing"

	"github.com/gmb-lib/go-sec-events/secevents"
	"github.com/go-make-bytes/authbyte/rolebyte"

	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// A service account that is a member of the organisation it names but holds no
// role toward the audience it asks is told exactly that, and the refusal leaves
// a security event.
func TestAMemberWithNoRoleTowardTheAudienceIsToldSoAndRecorded(t *testing.T) {
	events := &eventLog{}
	fake := &fakeResolver{memberships: []rolebyte.Membership{named(orgA, "Alpha Ltd", "other:read")}}
	app, _ := signInApp(t, withRegister(fake), recordingAudit(events))
	svc := newEdge(t, app)
	svc.basic = []string{"svc:caller", "caller-secret"}

	status, body := svc.post("/token", url.Values{
		"grant_type": {"client_credentials"}, "client_id": {"svc:caller"}, "audience": {"svc:target"}, "tenant": {orgA},
	})
	raw, _ := body["_raw"].(string)
	qt.Assert(t, qt.Equals(status, fasthttp.StatusForbidden), qt.Commentf("%s", raw))
	qt.Check(t, qt.StringContains(raw, `"code":"err:membership:noRoleForAudience"`))
	qt.Check(t, qt.StringContains(raw, `"detail":"this account holds no role toward svc:target in that organisation"`))
	qt.Check(t, qt.IsNil(body["access_token"]))

	events.mu.Lock()
	defer events.mu.Unlock()
	qt.Assert(t, qt.HasLen(events.events, 1))
	ev := events.events[0]
	qt.Check(t, qt.Equals(ev.EventType, secevents.EventAuthZDenied))
	qt.Assert(t, qt.IsNotNil(ev.Actor))
	qt.Check(t, qt.Equals(ev.Actor.ID, "svc:caller"))
	qt.Check(t, qt.Equals(ev.Attributes["audience"], any("svc:target")))
	qt.Check(t, qt.Equals(ev.Attributes["tenant"], any(orgA)))
}
