package routes

import (
	"maps"
	"net/url"
	"slices"

	"azugo.io/azugo"
	"github.com/valyala/fasthttp"
)

// authParams are an authorization request's parameters, read from the query of
// a GET or from the form body of a POST [OIDC Core §3.1.2.1], so that both
// methods answer alike.
type authParams url.Values

// queryParams reads the request's query.
func queryParams(ctx *azugo.Context) authParams {
	return argsParams(ctx.Request().URI().QueryArgs())
}

// requestParams reads an authorization request: the form body of a POST, the
// query of anything else. ok is false when the refusal is written.
func requestParams(ctx *azugo.Context) (authParams, bool) {
	if ctx.Method() == fasthttp.MethodPost {
		form, ok := postForm(ctx)
		if !ok {
			return nil, false
		}

		return argsParams(form), true
	}

	return queryParams(ctx), true
}

// postForm reads the form a browser posted, through the framework's reader: a
// body over the service's limit is refused with 413 and never parsed. The
// request's own PostArgs would read a body of any size. ok is false when the
// refusal is written.
func postForm(ctx *azugo.Context) (*fasthttp.Args, bool) {
	if _, err := ctx.Body.Bytes(); err != nil {
		ctx.Error(err)

		return nil, false
	}

	return ctx.Request().PostArgs(), true
}

// argsParams copies decoded arguments, which fasthttp reuses after the request.
func argsParams(args *fasthttp.Args) authParams {
	p := authParams{}
	for k, v := range args.All() {
		key := string(k)
		p[key] = append(p[key], string(v))
	}

	return p
}

// opt is the first value of key, or nil when it is absent or empty, as a query
// parameter read on its own is.
func (p authParams) opt(key string) *string {
	v := url.Values(p).Get(key)
	if v == "" {
		return nil
	}

	return &v
}

// get is the first value of key, or "" when it is absent.
func (p authParams) get(key string) string {
	return url.Values(p).Get(key)
}

// encode is the request as a query string, for an address that repeats it.
func (p authParams) encode() string {
	return url.Values(p).Encode()
}

// repeated names a parameter given more than once, which no request may do
// [RFC 6749 §3.1, §3.2]; resource alone may be repeated [RFC 8707 §2]. An
// empty value counts as given.
func (p authParams) repeated() (string, bool) {
	for _, name := range slices.Sorted(maps.Keys(p)) {
		if name != "resource" && len(p[name]) > 1 {
			return name, true
		}
	}

	return "", false
}

// formParams are the parameters of a posted form, URL-encoded or multipart, as
// the framework has read it: it must have been read before, under the body
// limit.
func formParams(ctx *azugo.Context) authParams {
	if form, err := ctx.Request().MultipartForm(); err == nil {
		return form.Value
	}

	return argsParams(ctx.Request().PostArgs())
}
