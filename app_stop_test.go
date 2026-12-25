package authbytecore

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
)

// A request still being served when the service is stopped gets its access
// record delivered, also when the sink refuses its first delivery: the record is
// buffered, and the buffer is flushed only after the last request is done.
func TestStopDeliversTheAccessRecordOfARequestInFlight(t *testing.T) {
	var (
		mu       sync.Mutex
		attempts int
		kept     []string
	)
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "t", "token_type": "DPoP", "expires_in": 300})

			return
		}
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if attempts++; attempts == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)

			return
		}
		kept = append(kept, string(body))
		w.WriteHeader(http.StatusCreated)
	}))
	defer sink.Close()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	qt.Assert(t, qt.IsNil(err))
	addr := l.Addr().String()
	qt.Assert(t, qt.IsNil(l.Close()))

	t.Setenv("SERVER_URLS", "http://"+addr)
	t.Setenv("ACCESS_AUDIT_URL", sink.URL)
	t.Setenv("AUDIT_ISSUER_URL", sink.URL)
	t.Setenv("AUDIT_CLIENT_SECRET", "secret")
	app := TestApp(t)

	entered, release := make(chan struct{}), make(chan struct{})
	app.Get("/testonly/read", func(ctx *azugo.Context) {
		close(entered)
		<-release
		app.Audit().IdentityCodeRead(ctx, "svc:reader", "person-read-while-stopping")
		ctx.Text("read")
	})

	started := make(chan error, 1)
	go func() { started <- app.Start() }()
	waitFor(t, func() bool { return dials(addr) })

	answered := make(chan error, 1)
	go func() {
		resp, err := http.Get("http://" + addr + "/testonly/read")
		if err == nil {
			err = resp.Body.Close()
			if err == nil && resp.StatusCode != http.StatusOK {
				err = fmt.Errorf("answered %d", resp.StatusCode)
			}
		}
		answered <- err
	}()
	<-entered

	stopped := make(chan struct{})
	go func() {
		app.Stop()
		close(stopped)
	}()
	// The stop is under way once no new connection is taken.
	waitFor(t, func() bool { return !dials(addr) })
	close(release)

	<-stopped
	qt.Check(t, qt.IsNil(<-answered))
	qt.Check(t, qt.IsNil(<-started))

	mu.Lock()
	defer mu.Unlock()
	qt.Assert(t, qt.HasLen(kept, 1), qt.Commentf("delivery attempts: %d", attempts))
	qt.Check(t, qt.IsTrue(strings.Contains(kept[0], "person-read-while-stopping")), qt.Commentf("%s", kept[0]))
}

func dials(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()

	return true
}

func waitFor(t *testing.T, done func() bool) {
	t.Helper()

	for end := time.Now().Add(10 * time.Second); !done(); time.Sleep(10 * time.Millisecond) {
		qt.Assert(t, qt.IsTrue(time.Now().Before(end)), qt.Commentf("timed out"))
	}
}
