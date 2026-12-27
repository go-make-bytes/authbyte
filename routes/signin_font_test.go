package routes

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// The served page reaches its stylesheet and every font file it names, and the
// faces together draw the Latvian letters.
func TestTheSignInPageReachesEveryFontItNames(t *testing.T) {
	app, _, _ := sharedApp(t, nil)
	tc := app.TestClient()

	p := showCardPage(t, tc, requestFor("plain-card", plainReturn, "challenge-of-some-length-0123456789012345678"))
	qt.Assert(t, qt.Equals(p.status, fasthttp.StatusOK), qt.Commentf("%s", p.body))
	qt.Assert(t, qt.StringContains(p.body, `href="/signin/style.css"`))
	qt.Check(t, qt.StringContains(p.header["Content-Security-Policy"], "font-src 'self';"))

	css := got(t)(tc.Get("/signin/style.css"))
	qt.Assert(t, qt.Equals(css.status, fasthttp.StatusOK))
	named := regexp.MustCompile(`url\("([^"]+)"\)`).FindAllStringSubmatch(css.body, -1)
	qt.Assert(t, qt.HasLen(named, 2))
	for _, m := range named {
		qt.Assert(t, qt.IsTrue(strings.HasPrefix(m[1], "/signin/")), qt.Commentf("%s: this host's own", m[1]))
		font := got(t)(tc.Get(m[1]))
		qt.Check(t, qt.Equals(font.status, fasthttp.StatusOK), qt.Commentf("%s", m[1]))
		qt.Check(t, qt.Equals(font.header["Content-Type"], "font/woff2"), qt.Commentf("%s", m[1]))
		qt.Check(t, qt.IsTrue(strings.HasPrefix(font.body, "wOF2")), qt.Commentf("%s", m[1]))
	}

	ranges := regexp.MustCompile(`U\+([0-9A-F]+)(?:-([0-9A-F]+))?`).FindAllStringSubmatch(css.body, -1)
	for _, letter := range "ĀāČčĒēĢģĪīĶķĻļŅņŠšŪūŽž" {
		drawn := false
		for _, m := range ranges {
			from, err := strconv.ParseInt(m[1], 16, 32)
			qt.Assert(t, qt.IsNil(err))
			to := from
			if m[2] != "" {
				to, err = strconv.ParseInt(m[2], 16, 32)
				qt.Assert(t, qt.IsNil(err))
			}
			drawn = drawn || (int64(letter) >= from && int64(letter) <= to)
		}
		qt.Check(t, qt.IsTrue(drawn), qt.Commentf("no face draws %c", letter))
	}
}
