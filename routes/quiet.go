package routes

import (
	"slices"
	"strings"
	"sync/atomic"

	"azugo.io/azugo"
	azugoconfig "azugo.io/azugo/config"
	"azugo.io/core/ratelimit"
	"github.com/valyala/fasthttp"
)

// A quiet ask is an authorization request with prompt=none: an application
// asking, with no page and no person's act, whether the browser is signed in.
// Every single sign-on application sends them by itself, so they have a limit of
// their own, and take nothing from the one on the requests a person starts.

// isQuietAsk reports whether the request's one prompt is none. Anything else,
// a request that cannot be read included, is counted as an ordinary one.
func isQuietAsk(ctx *azugo.Context) bool {
	args := ctx.Request().URI().QueryArgs()
	if ctx.Method() == fasthttp.MethodPost {
		// Read through the framework first, which refuses a body over the
		// service's limit unparsed.
		if _, err := ctx.Body.Bytes(); err != nil {
			return false
		}
		args = ctx.Request().PostArgs()
	}
	prompts := args.PeekMulti("prompt")

	return len(prompts) == 1 && slices.Equal(strings.Fields(string(prompts[0])), []string{"none"})
}

// limitAuthorize counts an authorization request against the limit of its kind:
// quiet asks against limit, the others as ordinary does.
func (r *router) limitAuthorize(limit *azugoconfig.RateLimit, ordinary azugo.RequestHandler) azugo.RequestHandler {
	var limiter atomic.Pointer[ratelimit.Limiter]

	return func(ctx *azugo.Context) {
		if !isQuietAsk(ctx) {
			ordinary(ctx)

			return
		}
		ctx.Header.Set("Cache-Control", "no-store")
		if !limit.Enabled {
			r.authorize(ctx)

			return
		}

		// Made at the first ask, when the application's cache is there. Two
		// made at once count in the same place, so either serves.
		l := limiter.Load()
		if l == nil {
			made, err := limit.New(ctx.App().Cache(), "sign-in-quiet", ratelimit.Instrumenter(ctx.App().Instrumenter()))
			if err != nil {
				ctx.Error(err)

				return
			}
			limiter.CompareAndSwap(nil, &made)
			l = limiter.Load()
		}
		// A count that cannot be taken refuses the request.
		res, err := (*l).Allow(ctx, "ip:"+ctx.IP().String())
		if err != nil {
			ctx.Error(err)

			return
		}
		if !res.Allowed {
			r.refuseQuietAsk(ctx)

			return
		}
		r.authorize(ctx)
	}
}

// refuseQuietAsk answers a quiet ask over its limit at the client's own address,
// which it checks first as every authorization request's is: a request naming no
// registered client and return address gets the cannot-start page. The error is
// the one a quiet ask that finds nobody signed in gets, so an application goes
// on as it does then, and shows the person nothing.
func (r *router) refuseQuietAsk(ctx *azugo.Context) {
	params, ok := requestParams(ctx)
	if !ok {
		return
	}
	req, ok := r.readAuthorize(ctx, params)
	if !ok {
		return
	}
	r.refuseAtClient(ctx, req, "login_required", "too many quiet sign-in asks from this address")
}
