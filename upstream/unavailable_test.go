package upstream

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-quicktest/qt"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// What a failing provider writes beside its status may hold anything, a person's
// data too. The error is logged as a warning, so it names the status and not the
// answer, which is a debug line.
func TestAFailingProvidersAnswerStaysOutOfTheError(t *testing.T) {
	const said = "no session for Anna Example"

	for _, status := range []int{http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusServiceUnavailable} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, said)
		}))
		t.Cleanup(srv.Close)

		core, logs := observer.New(zapcore.DebugLevel)
		p, err := New(context.Background(), Config{
			AuthorityURL: srv.URL, AuthorizeURL: srv.URL, TokenURL: srv.URL, UserInfoURL: srv.URL, ClientID: "cid",
		}, zap.New(core))
		qt.Assert(t, qt.IsNil(err))

		_, exchange := p.Exchange(context.Background(), "code", "https://cb")
		_, userinfo := p.userInfoBody(context.Background(), "tok")

		for call, err := range map[string]error{"token exchange": exchange, "userinfo": userinfo} {
			at := qt.Commentf("%s %d", call, status)
			qt.Check(t, qt.ErrorIs(err, ErrUnavailable), at)
			qt.Check(t, qt.ErrorMatches(err, `.*`+call+` returned \d{3}`), at)
		}

		qt.Check(t, qt.Equals(logs.FilterField(zap.ByteString("body", []byte(said))).Len(), 2))
		qt.Check(t, qt.Equals(logs.Filter(func(e observer.LoggedEntry) bool { return e.Level > zapcore.DebugLevel }).Len(), 0))
	}
}
