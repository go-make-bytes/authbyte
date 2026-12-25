package upstream

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-quicktest/qt"
)

// The issuer a discovery document names is the authority it was fetched from
// [OpenID Connect Discovery 1.0 §4.3], a terminating slash no difference [§4.1].
// Only an issuer set explicitly may differ: then the document's is not used.
func TestADiscoveredIssuerMustBeTheAuthority(t *testing.T) {
	var named string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "http://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": named, "authorization_endpoint": base + "/authz",
			"token_endpoint": base + "/tok", "userinfo_endpoint": base + "/ui",
		})
	}))
	defer srv.Close()

	start := func(authority, issuer string) (*Provider, error) {
		return New(context.Background(), Config{AuthorityURL: authority, Issuer: issuer, ClientID: "cid"}, nil)
	}

	for _, other := range []string{"https://idp.example", srv.URL + "/tenant", srv.URL + "//"} {
		named = other
		_, err := start(srv.URL, "")
		qt.Check(t, qt.ErrorMatches(err, `oidc: discovery document at .* names the issuer .*, not the authority .*`), qt.Commentf("%s", other))
	}

	for _, same := range []struct{ authority, named string }{
		{srv.URL, srv.URL},
		{srv.URL, srv.URL + "/"},
		{srv.URL + "/", srv.URL},
	} {
		named = same.named
		p, err := start(same.authority, "")
		qt.Assert(t, qt.IsNil(err), qt.Commentf("%v", same))
		qt.Check(t, qt.Equals(p.Issuer(), same.named))
	}

	named = "https://idp.example"
	p, err := start(srv.URL, "https://public.example")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(p.Issuer(), "https://public.example"))
}
