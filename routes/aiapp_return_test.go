package routes

import (
	"net/url"
	"strings"
	"testing"

	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// The page that connects an assistant names the host the answer goes to,
// whenever that is not the person's own computer: in the page's language,
// escaped, whole, and with a name outside ASCII in its punycode.
func TestTheAssistantPageNamesWhereTheAppReturns(t *testing.T) {
	long := "accounts.google.com.sign-in." + strings.Repeat("a", 60) + ".evil.example"
	returns := []struct {
		address, host string
	}{
		{"http://localhost:33418/callback", ""},
		{"http://127.0.0.1:9/callback", ""},
		{"http://[::1]:9/callback", ""},
		{"https://localhost/callback", ""},
		{"https://app.assistant.example/cb", "app.assistant.example"},
		{"https://App.Assistant.Example:443/cb", "app.assistant.example"},
		{"https://app.assistant.example:8443/cb", "app.assistant.example:8443"},
		{"https://" + long + "/cb", long},
		{"https://xn--bcher-kva.example/cb", "xn--bcher-kva.example"},
		{"https://b\u00fccher.example/cb", "xn--bcher-kva.example"},
		{"https://localhost.evil.example/cb", "localhost.evil.example"},
		{`https://a"<b>.example/cb`, "a&#34;&lt;b&gt;.example"},
	}
	all := make([]string, 0, len(returns))
	for _, r := range returns {
		all = append(all, "'"+r.address+"'")
	}
	d := aiAppOf(t, strings.Replace(aiRegistry, "redirect_uris: [http://localhost:33418/callback]",
		"redirect_uris: ["+strings.Join(all, ", ")+"]", 1))

	for _, r := range returns {
		tc := d.app.TestClient()
		page := d.signInAs(t, tc, annasOID, aiAsk(randomToken(32), url.Values{"redirect_uri": {r.address}}))
		qt.Assert(t, qt.Equals(page.status, fasthttp.StatusOK), qt.Commentf("%s: %s", r.address, page.body))
		if r.host == "" {
			qt.Check(t, qt.Not(qt.StringContains(page.body, `class="back"`)), qt.Commentf("%s", r.address))

			continue
		}
		qt.Check(t, qt.StringContains(page.body,
			`<p class="back">Next, <b>`+r.host+`</b> opens. Go on only if you know that site.</p>`),
			qt.Commentf("%s: %s", r.address, page.body))
	}

	tc := d.app.TestClient()
	// The person's own choice of language, kept by their browser.
	got(t)(tc.Get("/signin/language?lang=lv", asBrowser(tc)))
	page := d.signInAs(t, tc, annasOID, aiAsk(randomToken(32),
		url.Values{"redirect_uri": {"https://app.assistant.example/cb"}}))
	qt.Check(t, qt.StringContains(page.body,
		"<p class=\"back\">P\u0113c tam atv\u0113rsies <b>app.assistant.example</b>. Turpiniet tikai tad, ja \u0161o vietni paz\u012bstat.</p>"))
}
