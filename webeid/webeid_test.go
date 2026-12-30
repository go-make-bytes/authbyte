package webeid

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	"github.com/gmb-lib/go-authbyte/authclient"
)

// standIn is the token endpoint and the engine in one server.
type standIn struct {
	tokenStatus, status int
	body                string
	hangs               bool
	asked               atomic.Int32
}

func (s *standIn) serve(t *testing.T) *httptest.Server {
	t.Helper()
	release := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		if s.tokenStatus != 0 {
			w.WriteHeader(s.tokenStatus)

			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"t","token_type":"DPoP","expires_in":300}`))
	})
	mux.HandleFunc("/auth/validate", func(w http.ResponseWriter, _ *http.Request) {
		s.asked.Add(1)
		if s.hangs {
			select {
			case <-release:
			case <-time.After(10 * time.Second):
			}
		}
		w.WriteHeader(s.status)
		_, _ = w.Write([]byte(s.body))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	return srv
}

// check runs one validation inside a request, as the sign-in does.
func check(t *testing.T, a *Adapter, token string) (subj *Subject, err error) {
	t.Helper()
	app := azugo.NewTestApp()
	app.Get("/check", func(ctx *azugo.Context) {
		subj, err = a.Validate(ctx, json.RawMessage(token), "nonce")
	})
	app.Start(t)
	defer app.Stop()

	resp, rerr := app.TestClient().Get("/check")
	qt.Assert(t, qt.IsNil(rerr))
	fasthttp.ReleaseResponse(resp)

	return subj, err
}

func adapterFor(t *testing.T, url string) *Adapter {
	t.Helper()
	ac, err := authclient.New(&authclient.Configuration{
		IssuerURL: url, ServiceClientID: "svc:test", ServiceClientSecret: "test",
	})
	qt.Assert(t, qt.IsNil(err))

	return New(ac, url, "svc:web-eid", "webeid:validate")
}

// problem is a refusal as the engine writes one.
func problem(status int, code, detail string) string {
	return fmt.Sprintf(`{"title":"t","status":%d,"code":%q,"detail":%q}`, status, code, detail)
}

// Only the engine's verdict on a token is a refusal of the card; anything that
// kept it from giving one matches ErrUnavailable. Neither yields a subject. A
// verdict is told by its code, not by its status: the engine answers 401 also to
// a call it does not take.
func TestValidateTellsARefusalFromACheckNotMade(t *testing.T) {
	verdict := func(status int) *standIn {
		return &standIn{status: status, body: problem(status, "err:webeid:certificateNotTrusted", "not trusted")}
	}
	answers := func(status int, code string) *standIn {
		return &standIn{status: status, body: problem(status, code, "")}
	}
	for _, c := range []struct {
		name      string
		engine    *standIn
		unchecked bool
		says      string
	}{
		{"a verdict, 400", verdict(400), false, "400 err:webeid:certificateNotTrusted"},
		{"a verdict, 401", verdict(401), false, "401 err:webeid:certificateNotTrusted"},
		{"a verdict, 422", verdict(422), false, "422 err:webeid:certificateNotTrusted"},
		{"the service token refused by the engine", answers(401, "err:request:unauthorized"), true, "401 err:request:unauthorized"},
		{"a refusal with another detail", &standIn{status: 401, body: problem(401, "err:request:unauthorized", "x")}, true, "401"},
		{"a request that does not read", answers(400, "err:request:invalid"), true, "400 err:request:invalid"},
		{"a bare 401", &standIn{status: 401}, true, "401"},
		{"a code that is not one", answers(401, "err:webeid:x\ny"), true, "401"},
		{"nothing trusted yet", answers(503, "err:webeid:trustNotLoaded"), true, "503 err:webeid:trustNotLoaded"},
		{"the revocation check failed", answers(502, "err:webeid:ocspRequestFailed"), true, "502"},
		{"403", verdict(403), true, "403"},
		{"404", verdict(404), true, "404"},
		{"408", verdict(408), true, "408"},
		{"429", verdict(429), true, "429"},
		{"500", &standIn{status: 500}, true, "500"},
		{"a redirect", &standIn{status: 302}, true, "302"},
		{"an answer that is not JSON", &standIn{status: 200, body: "<html>"}, true, ""},
		{"the token endpoint refuses", &standIn{tokenStatus: 401, status: 200, body: "{}"}, true, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			subj, err := check(t, adapterFor(t, c.engine.serve(t).URL), `{"signature":"the-token"}`)
			qt.Assert(t, qt.IsNotNil(err))
			qt.Check(t, qt.IsNil(subj))
			qt.Check(t, qt.Equals(errors.Is(err, ErrUnavailable), c.unchecked), qt.Commentf("%v", err))
			// The log line is made of this text.
			qt.Check(t, qt.StringContains(err.Error(), c.says))
			qt.Check(t, qt.Not(qt.StringContains(err.Error(), "the-token")))
		})
	}
}

func TestValidateReadsTheSubject(t *testing.T) {
	engine := &standIn{status: 200, body: `{"idCode":"code-of-a-test","countryCode":"LV"}`}

	subj, err := check(t, adapterFor(t, engine.serve(t).URL), `{}`)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(subj.IDCode, "code-of-a-test"))
}

func TestValidateStopsWaiting(t *testing.T) {
	a := adapterFor(t, (&standIn{status: 200, body: "{}", hangs: true}).serve(t).URL)
	qt.Check(t, qt.Equals(a.timeout, 15*time.Second))
	a.timeout = 300 * time.Millisecond

	start := time.Now()
	subj, err := check(t, a, `{}`)
	qt.Check(t, qt.IsNil(subj))
	qt.Check(t, qt.ErrorIs(err, ErrUnavailable))
	qt.Check(t, qt.IsTrue(time.Since(start) < 5*time.Second))
}

// A token that is not JSON is the caller's fault: refused, and nothing is sent.
func TestValidateRefusesATokenThatIsNotJSONWithoutACall(t *testing.T) {
	engine := &standIn{status: 200, body: "{}"}

	_, err := check(t, adapterFor(t, engine.serve(t).URL), `{`)
	qt.Assert(t, qt.IsNotNil(err))
	qt.Check(t, qt.IsFalse(errors.Is(err, ErrUnavailable)))
	qt.Check(t, qt.Equals(engine.asked.Load(), int32(0)))
}
