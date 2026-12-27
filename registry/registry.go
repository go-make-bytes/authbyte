// Package registry holds the service client registry — the authoritative
// client ↔ audience ↔ scope matrix. It is a declarative YAML
// document held in Vault, materialized to a file by the Vault agent and loaded
// + validated at startup, then cached in memory. It carries only secret_refs,
// never the secrets themselves.
package registry

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
	"strings"
	"unicode"

	yaml "go.yaml.in/yaml/v3"
)

// Errors returned by registry operations.
var (
	ErrUnknownClient         = errors.New("registry: unknown or disabled service client")
	ErrBadSecret             = errors.New("registry: client secret mismatch")
	ErrGrantDenied           = errors.New("registry: requested audience/scope not granted")
	ErrUnknownSignInClient   = errors.New("registry: unknown or disabled sign-in client")
	ErrRedirectURINotAllowed = errors.New("registry: redirect_uri not in allowed list")
)

// The two client types [RFC 6749 §2.1]: a confidential client holds a secret and
// proves itself with it; a public client holds none and is protected by PKCE.
const (
	ClientConfidential = "confidential"
	ClientPublic       = "public"
)

// KindAIApp is the kind of a sign-in client that is an AI app a person connects
// to one resource (an MCP server) as one of their own assistants [MCP 2026-07-28
// basic/authorization]: a public client sent back to a loopback or https address,
// whose tokens are addressed to its one resource, carry the boxes it may ask for
// that the person and the assistant both hold, and are plain bearer tokens. A
// client with no kind is an application's own sign-in.
const KindAIApp = "ai_app"

// The personal claims a sign-in client's tokens may carry, each only when its row
// lists it.
const (
	ClaimName         = "name"
	ClaimGivenName    = "given_name"
	ClaimFamilyName   = "family_name"
	ClaimSerialNumber = "serial_number"
)

var knownClaims = []string{ClaimName, ClaimGivenName, ClaimFamilyName, ClaimSerialNumber}

// ReservedScopeGroup is the scope group the membership register alone gives out:
// every `deployment:<level>` scope is answered by the register, as a scope that
// counts only on a high sign-in. No registry entry may name one, so the document
// can never hand it to a client, an assistant or a person's baseline.
const ReservedScopeGroup = "deployment"

// InReservedGroup reports whether a scope belongs to [ReservedScopeGroup]: its
// group, the part before the first colon, is exactly that name.
func InReservedGroup(s string) bool {
	group, _, ok := strings.Cut(s, ":")

	return ok && group == ReservedScopeGroup
}

// checkNotReserved refuses a registry scope list that holds a scope of the
// reserved group; what names the list in the error ("grant to ...").
func checkNotReserved(owner, what string, scopes []string) error {
	for _, s := range scopes {
		if InReservedGroup(s) {
			return fmt.Errorf("registry: %s: %s %q is in the %q scope group, which only the membership register gives out",
				owner, what, s, ReservedScopeGroup)
		}
	}

	return nil
}

// Grant is a single audience the client may target and the scopes it may
// request toward it.
type Grant struct {
	Audience string   `yaml:"audience"`
	Scopes   []string `yaml:"scopes"`
	// AssistantLevels names the levels of Scopes that may ride a token made
	// through a person's assistant: exchanging such a token, the client keeps a
	// level toward this audience only when it is named here. Empty by default, so
	// a level of authority never reaches an assistant unless a deployment names it.
	AssistantLevels []string `yaml:"assistant_levels"`
}

// Client is one registered service client.
type Client struct {
	ClientID  string  `yaml:"client_id"`
	SecretRef string  `yaml:"secret_ref"`
	Enabled   bool    `yaml:"enabled"`
	Grants    []Grant `yaml:"grants"`
	// ActFrom names the audiences whose user tokens the client may exchange to
	// act for their person (RFC 8693): a product's edge lists its product's user
	// audience. A token addressed to the client itself is always accepted, so a
	// service passing on what was delegated to it needs no entry.
	ActFrom []string `yaml:"act_from"`
}

// SignInClient is a registered client that signs people in. Each one carries what
// its product needs, so one deployment can serve several products: its own user
// audience, the scopes and personal claims its tokens carry, the sign-in methods it
// allows, and the addresses it may be sent back to. The setting names follow the
// client metadata the standards define where one exists [RFC 7591 §2].
type SignInClient struct {
	ClientID string `yaml:"client_id"`
	Enabled  bool   `yaml:"enabled"`
	// Kind is KindAIApp for an AI app a person connects as one of their
	// assistants; empty for an application's own sign-in.
	Kind string `yaml:"kind"`
	// Type is confidential (an edge that holds SecretRef's secret and proves
	// itself with it) or public (no secret; PKCE protects the flow).
	Type      string `yaml:"type"`
	SecretRef string `yaml:"secret_ref"`
	// Audience is the audience of this client's user tokens. An AI app's is the
	// one resource it may ask for, the MCP server's canonical address
	// [RFC 8707 §2].
	Audience string `yaml:"audience"`
	// Scopes are, for an AI app alone, the boxes (`service/feature:act`) it may
	// ask for; what its tokens carry is those the person and the assistant both
	// hold.
	Scopes []string `yaml:"scopes"`
	// MembershipRequired says whether the people who log in through this client
	// must hold a membership in the register: true for a product whose
	// organisations decide who belongs (a person without a membership is refused
	// a token), false for a public portal that admits whoever can authenticate
	// (its people are minted BaselineScopes and never consulted in the register).
	// Unset means "required whenever a register is wired" — the safe default.
	// A client with membership is a first-party one: it is told the id and name of
	// every organisation a person belongs to, so an outside application is never
	// registered so.
	MembershipRequired *bool `yaml:"membership_required"`
	// BaselineScopes are what a person signing in through this client is minted
	// when no membership is consulted.
	BaselineScopes []string `yaml:"baseline_scopes"`
	// HighScopes says whether the tokens of the people who sign in through this
	// client may carry the scopes the register marks as counting only on a high
	// sign-in. Off unless set; even then they are added only when the session's
	// assurance level is high.
	HighScopes bool `yaml:"high_scopes"`
	// Claims are the personal claims its tokens carry, from the known four; the
	// identity code (serial_number) only where it is listed.
	Claims []string `yaml:"claims"`
	// Methods are the sign-in methods it allows, by this service's method names;
	// those the deployment does not offer are never offered to it.
	Methods []string `yaml:"methods"`
	// Signing says the client signs: its identity answer carries the signing flows
	// a login method permits, and a sign-in through it captures the person's
	// signing identities.
	Signing bool `yaml:"signing"`
	// SingleSignOn lets the client be answered from the browser's shared session,
	// with no page, when that session fits its request. Off unless set. Every
	// sign-in joins the shared session whatever this says; it decides only the
	// answering.
	SingleSignOn bool `yaml:"single_sign_on"`
	// ClientName and LogoURI name the client to the person on the sign-in page.
	ClientName string `yaml:"client_name"`
	LogoURI    string `yaml:"logo_uri"`
	// RedirectURIs are where a sign-in may return; PostLogoutRedirectURIs where a
	// sign-out may land; BackchannelLogoutURI where a sign-out is told to the edge.
	RedirectURIs           []string `yaml:"redirect_uris"`
	PostLogoutRedirectURIs []string `yaml:"post_logout_redirect_uris"`
	BackchannelLogoutURI   string   `yaml:"backchannel_logout_uri"`
}

// Document is the parsed registry document.
type Document struct {
	ServiceClients []Client       `yaml:"service_clients"`
	SignInClients  []SignInClient `yaml:"sign_in_clients"`
}

// Registry is the in-memory, validated registry.
type Registry struct {
	clients       map[string]Client
	signInClients map[string]SignInClient
	// secrets maps client_id → the SHA-256 of its resolved secret, for service clients and
	// confidential sign-in clients alike (an id is in one section only).
	// Resolution is provided by the caller (it reads each secret_ref from Vault);
	// the registry itself never stores secrets in the document.
	secrets map[string][sha256.Size]byte
}

// SecretResolver resolves a client's secret_ref to the actual secret value.
type SecretResolver func(clientID, secretRef string) (string, error)

// Load parses, validates and caches a registry document. resolve is called per
// enabled client to fetch its secret from the secret store; pass nil to skip
// secret resolution (e.g. in tests that supply secrets directly).
func Load(doc []byte, resolve SecretResolver) (*Registry, error) {
	// An unknown key is refused rather than ignored, so a misspelled setting
	// stops the start instead of loading as its absence.
	var d Document
	dec := yaml.NewDecoder(bytes.NewReader(doc))
	dec.KnownFields(true)
	if err := dec.Decode(&d); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("registry: parse: %w", err)
	}

	r := &Registry{
		clients:       make(map[string]Client, len(d.ServiceClients)),
		signInClients: make(map[string]SignInClient, len(d.SignInClients)),
		secrets:       make(map[string][sha256.Size]byte),
	}

	for _, c := range d.ServiceClients {
		if err := validateClient(c); err != nil {
			return nil, err
		}

		if _, dup := r.clients[c.ClientID]; dup {
			return nil, fmt.Errorf("registry: duplicate client_id %q", c.ClientID)
		}

		r.clients[c.ClientID] = c

		if c.Enabled && resolve != nil {
			secret, err := resolve(c.ClientID, c.SecretRef)
			if err != nil {
				return nil, fmt.Errorf("registry: resolve secret for %q: %w", c.ClientID, err)
			}

			r.SetSecret(c.ClientID, secret)
		}
	}

	for _, sc := range d.SignInClients {
		if err := validateSignInClient(sc); err != nil {
			return nil, err
		}

		if _, dup := r.signInClients[sc.ClientID]; dup {
			return nil, fmt.Errorf("registry: duplicate sign-in client_id %q", sc.ClientID)
		}
		// One id in both sections would have two secrets and two meanings at the
		// token endpoint.
		if _, dup := r.clients[sc.ClientID]; dup {
			return nil, fmt.Errorf("registry: client_id %q is both a service client and a sign-in client", sc.ClientID)
		}

		r.signInClients[sc.ClientID] = sc

		if sc.Enabled && sc.Type == ClientConfidential && resolve != nil {
			secret, err := resolve(sc.ClientID, sc.SecretRef)
			if err != nil {
				return nil, fmt.Errorf("registry: resolve secret for %q: %w", sc.ClientID, err)
			}

			r.SetSecret(sc.ClientID, secret)
		}
	}

	// A sign-in client's ID tokens are addressed to its client_id, so that id
	// must be no audience a door accepts, or its ID tokens would open the door.
	audiences := map[string]bool{}
	for _, sc := range r.signInClients {
		audiences[sc.Audience] = true
	}
	for _, c := range r.clients {
		for _, g := range c.Grants {
			audiences[g.Audience] = true
		}
	}
	for id := range r.signInClients {
		if audiences[id] {
			return nil, fmt.Errorf("registry: sign-in client_id %q is also an audience; its ID tokens would be accepted there", id)
		}
	}

	return r, nil
}

func validateClient(c Client) error {
	if c.ClientID == "" {
		return errors.New("registry: client with empty client_id")
	}
	if c.Enabled && c.SecretRef == "" {
		return fmt.Errorf("registry: client %q has no secret_ref", c.ClientID)
	}

	for i, g := range c.Grants {
		if g.Audience == "" {
			return fmt.Errorf("registry: client %q has a grant with empty audience", c.ClientID)
		}
		// Only the first grant toward an audience is ever read.
		if slices.ContainsFunc(c.Grants[:i], func(o Grant) bool { return o.Audience == g.Audience }) {
			return fmt.Errorf("registry: client %q has two grants to %q", c.ClientID, g.Audience)
		}
		owner := fmt.Sprintf("client %q grant to %q", c.ClientID, g.Audience)
		for _, s := range g.Scopes {
			if !IsBox(s) && !IsLevel(s) {
				return fmt.Errorf("registry: client %q grant to %q: scope %q is neither a box (service/feature:act) nor a level (group:level)",
					c.ClientID, g.Audience, s)
			}
		}
		if err := checkNotReserved(owner, "scope", g.Scopes); err != nil {
			return err
		}
		if err := checkNotReserved(owner, "assistant_levels", g.AssistantLevels); err != nil {
			return err
		}
		for _, s := range g.AssistantLevels {
			if !IsLevel(s) {
				return fmt.Errorf("registry: client %q grant to %q: assistant_levels %q is not a level (group:level)",
					c.ClientID, g.Audience, s)
			}
			if !slices.Contains(g.Scopes, s) {
				return fmt.Errorf("registry: client %q grant to %q: assistant_levels %q is not among the grant's scopes",
					c.ClientID, g.Audience, s)
			}
		}
	}

	if slices.Contains(c.ActFrom, "") {
		return fmt.Errorf("registry: client %q has an empty act_from audience", c.ClientID)
	}

	return nil
}

func validateSignInClient(c SignInClient) error {
	if c.ClientID == "" {
		return errors.New("registry: sign-in client with empty client_id")
	}
	bad := func(format string, args ...any) error {
		return fmt.Errorf("registry: sign-in client %q "+format, append([]any{c.ClientID}, args...)...)
	}

	switch c.Type {
	case ClientConfidential:
		if c.Enabled && c.SecretRef == "" {
			return bad("is confidential and has no secret_ref")
		}
	case ClientPublic:
		if c.SecretRef != "" {
			return bad("is public and must not have a secret_ref")
		}
	default:
		return bad("has type %q; want %s or %s", c.Type, ClientConfidential, ClientPublic)
	}

	if c.Audience == "" {
		return bad("has no audience")
	}
	if c.Enabled && len(c.RedirectURIs) == 0 {
		return bad("has no redirect_uris")
	}
	// The baseline is minted only to people no membership is asked about.
	if len(c.BaselineScopes) > 0 && c.MembershipRequired != nil && *c.MembershipRequired {
		return bad("requires a membership, so its baseline_scopes could never apply")
	}
	// A baseline scope is a box or a level, as a grant's scope is, and never one
	// of the reserved group: those come only from the register.
	for _, s := range c.BaselineScopes {
		if !IsBox(s) && !IsLevel(s) {
			return bad("baseline_scopes %q is neither a box (service/feature:act) nor a level (group:level)", s)
		}
	}
	if err := checkNotReserved(fmt.Sprintf("sign-in client %q", c.ClientID), "baseline_scopes", c.BaselineScopes); err != nil {
		return err
	}
	// The scopes that count only on a high sign-in come from the register's
	// answer, which a client with no membership asked never has.
	if c.HighScopes && c.MembershipRequired != nil && !*c.MembershipRequired {
		return bad("does not ask the register about its people, so high_scopes could never apply")
	}
	// A signing session's identities are read from the provider at a sign-in; an
	// answer from the shared session has no provider to read them from.
	if c.Signing && c.SingleSignOn {
		return bad("signs, so it cannot be single_sign_on: its signing identities are read at a sign-in")
	}
	for _, claim := range c.Claims {
		if !slices.Contains(knownClaims, claim) {
			return bad("lists claim %q; the known claims are %s", claim, strings.Join(knownClaims, ", "))
		}
	}

	confidential := c.Type == ClientConfidential
	for _, u := range c.RedirectURIs {
		if err := checkAddress(u, true); err != nil {
			return bad("redirect_uris %q: %w", u, err)
		}
	}
	for _, u := range c.PostLogoutRedirectURIs {
		if err := checkAddress(u, confidential); err != nil {
			return bad("post_logout_redirect_uris %q: %w", u, err)
		}
	}
	if c.BackchannelLogoutURI != "" {
		if err := checkAddress(c.BackchannelLogoutURI, confidential); err != nil {
			return bad("backchannel_logout_uri %q: %w", c.BackchannelLogoutURI, err)
		}
	}
	if c.LogoURI != "" {
		if err := checkAddress(c.LogoURI, false); err != nil {
			return bad("logo_uri %q: %w", c.LogoURI, err)
		}
	}

	switch c.Kind {
	case "":
		if len(c.Scopes) > 0 {
			return bad("lists scopes, which only an %s takes", KindAIApp)
		}
	case KindAIApp:
		return validateAIApp(c, bad)
	default:
		return bad("has kind %q; want none or %s", c.Kind, KindAIApp)
	}

	return nil
}

// validateAIApp checks what an AI app's row may hold: a public client with no
// claims, no signing and no page-less answering, since every sign-in through it
// asks which assistant it is; sent back only to a loopback or https address
// [MCP 2026-07-28 basic/authorization/security-considerations#communication-security];
// its audience one resource, an absolute https (or loopback) address with no
// fragment [RFC 8707 §2]; and the boxes it may ask for.
func validateAIApp(c SignInClient, bad func(string, ...any) error) error {
	if c.Type != ClientPublic {
		return bad("is an %s, which is a public client", KindAIApp)
	}
	if len(c.Claims) > 0 || c.Signing || c.SingleSignOn || len(c.BaselineScopes) > 0 || c.HighScopes ||
		(c.MembershipRequired != nil && !*c.MembershipRequired) {
		return bad("is an %s: it takes no claims, signing, single_sign_on, baseline_scopes, high_scopes or a sign-in without a membership", KindAIApp)
	}
	if err := checkResource(c.Audience); err != nil {
		return bad("audience %q is not a resource: %w", c.Audience, err)
	}
	for _, u := range c.RedirectURIs {
		if err := checkLoopbackOrHTTPS(u); err != nil {
			return bad("redirect_uris %q: %w", u, err)
		}
	}
	if len(c.Scopes) == 0 {
		return bad("is an %s and lists no scopes", KindAIApp)
	}
	for _, s := range c.Scopes {
		if !IsBox(s) {
			return bad("scopes %q is not a box (service/feature:act)", s)
		}
	}

	return nil
}

// IsBox reports whether a scope is a box, `service/feature:act`, rather than a
// group:level.
func IsBox(s string) bool {
	group, act, ok := strings.Cut(s, ":")

	return ok && act != "" && strings.Contains(group, "/") &&
		!strings.HasPrefix(group, "/") && !strings.HasSuffix(group, "/") && !strings.ContainsFunc(s, unicode.IsSpace)
}

// IsLevel reports whether a scope is a level, `group:level`: one colon, no slash,
// no whitespace, both halves non-empty.
func IsLevel(s string) bool {
	group, level, ok := strings.Cut(s, ":")

	return ok && group != "" && level != "" && !strings.Contains(level, ":") &&
		!strings.Contains(s, "/") && !strings.ContainsFunc(s, unicode.IsSpace)
}

// checkResource accepts a resource's canonical address: absolute, no fragment,
// on https, or on http on a loopback host.
func checkResource(raw string) error {
	if err := checkLoopbackOrHTTPS(raw); err != nil {
		return err
	}
	if u, _ := url.Parse(raw); u.RawQuery != "" {
		return errors.New("carries a query")
	}

	return nil
}

// checkLoopbackOrHTTPS accepts an absolute address with no fragment on https, or
// on http when its host is a loopback name or address.
func checkLoopbackOrHTTPS(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if !u.IsAbs() || u.Host == "" {
		return errors.New("not an absolute address")
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return errors.New("carries a fragment")
	}
	if u.User != nil {
		return errors.New("carries a user name")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopback(u.Hostname()) {
			return nil
		}

		return errors.New("http only on a loopback host")
	default:
		return fmt.Errorf("scheme %q not allowed here", u.Scheme)
	}
}

// IsLoopback reports whether host, a URL's host name without its port, is this
// machine: localhost or a loopback address.
func IsLoopback(host string) bool { return isLoopback(host) }

// isLoopback reports whether host names this machine: localhost, or a loopback
// address.
func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)

	return ip != nil && ip.IsLoopback()
}

// SameResource reports whether a resource a client named is the registered one:
// equal once the scheme and the host are compared without regard to letter case
// [MCP 2026-07-28 basic/authorization#canonical-server-uri]; the rest, the path
// and the port alike, exactly.
func SameResource(registered, named string) bool {
	r, err := url.Parse(registered)
	if err != nil {
		return false
	}
	n, err := url.Parse(named)
	if err != nil || n.RawQuery != "" || n.Fragment != "" || strings.Contains(named, "#") || n.User != nil {
		return false
	}

	return strings.EqualFold(r.Scheme, n.Scheme) && strings.EqualFold(r.Host, n.Host) &&
		r.EscapedPath() == n.EscapedPath() && r.User == nil
}

// AIApp is the enabled AI app registered as clientID.
func (r *Registry) AIApp(clientID string) (SignInClient, bool) {
	c, ok := r.signInClients[clientID]
	if !ok || !c.Enabled || c.Kind != KindAIApp {
		return SignInClient{}, false
	}

	return c, true
}

// checkAddress accepts an absolute address with no fragment [RFC 6749 §3.1.2],
// on https, or on http where httpAllowed: a sign-out or back-channel address may
// use http only for a confidential client [OIDC RP-Initiated Logout §3.1]
// [OIDC Back-Channel Logout §2.2]. A sign-in return keeps the http it has always
// been allowed (an edge reached inside its own network).
func checkAddress(raw string, httpAllowed bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if !u.IsAbs() || u.Host == "" {
		return errors.New("not an absolute address")
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return errors.New("carries a fragment")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !httpAllowed) {
		return fmt.Errorf("scheme %q not allowed here", u.Scheme)
	}

	return nil
}

// SetSecret overrides a client's resolved secret (used by tests).
func (r *Registry) SetSecret(clientID, secret string) {
	// No secret is no entry: an empty one never matches.
	if secret == "" {
		delete(r.secrets, clientID)

		return
	}
	r.secrets[clientID] = sha256.Sum256([]byte(secret))
}

// Authenticate verifies the client id + secret and returns the client.
func (r *Registry) Authenticate(clientID, secret string) (Client, error) {
	// Compared before the client is looked at, so that an unknown one costs the
	// same as a known one.
	match := r.secretMatches(clientID, secret)

	c, ok := r.clients[clientID]
	if !ok || !c.Enabled {
		return Client{}, ErrUnknownClient
	}

	if !match {
		return Client{}, ErrBadSecret
	}

	return c, nil
}

// grantToward returns an enabled client's grant toward an audience.
func (r *Registry) grantToward(clientID, audience string) (*Grant, error) {
	c, ok := r.clients[clientID]
	if !ok || !c.Enabled {
		return nil, ErrUnknownClient
	}

	for i := range c.Grants {
		if c.Grants[i].Audience == audience {
			return &c.Grants[i], nil
		}
	}

	return nil, fmt.Errorf("%w: audience %q", ErrGrantDenied, audience)
}

// AllowedScopes returns the scopes a client may receive toward an audience,
// intersected with the requested scopes. It errors if the audience is not
// granted or any requested scope is outside the grant.
func (r *Registry) AllowedScopes(clientID, audience string, requested []string) ([]string, error) {
	grant, err := r.grantToward(clientID, audience)
	if err != nil {
		return nil, err
	}

	allowed := make(map[string]struct{}, len(grant.Scopes))
	for _, s := range grant.Scopes {
		allowed[s] = struct{}{}
	}

	// No explicit request → grant the full set for the audience.
	if len(requested) == 0 {
		return append([]string(nil), grant.Scopes...), nil
	}

	out := make([]string, 0, len(requested))
	for _, s := range requested {
		if _, ok := allowed[s]; !ok {
			return nil, fmt.Errorf("%w: scope %q", ErrGrantDenied, s)
		}

		out = append(out, s)
	}

	return out, nil
}

// ExchangeScopes returns the scopes a token exchange made on a person's behalf
// issues toward an audience: the requested scopes the client's grant holds, in
// the order asked, and apart the ones it leaves out. Unlike a client's own
// sign-in (AllowedScopes), a scope outside the grant does not refuse the whole
// request: it is left out, so a box the deployment has not granted yet costs
// that box alone [RFC 8693 §2.2.1]. It errors when the client is unknown or
// disabled, when the audience is not granted, and when scopes were asked and
// none of them is in the grant: such a request is never answered with the
// whole grant, which only a request that asks nothing gets.
func (r *Registry) ExchangeScopes(clientID, audience string, requested []string) (issued, left []string, err error) {
	grant, err := r.grantToward(clientID, audience)
	if err != nil {
		return nil, nil, err
	}

	if len(requested) == 0 {
		return append([]string(nil), grant.Scopes...), nil, nil
	}

	allowed := make(map[string]struct{}, len(grant.Scopes))
	for _, s := range grant.Scopes {
		allowed[s] = struct{}{}
	}

	issued = make([]string, 0, len(requested))
	for _, s := range requested {
		if _, ok := allowed[s]; ok {
			issued = append(issued, s)

			continue
		}

		left = append(left, s)
	}

	if len(issued) == 0 {
		return nil, left, fmt.Errorf("%w: no scope asked is granted toward audience %q", ErrGrantDenied, audience)
	}

	return issued, left, nil
}

// AssistantLevels returns the levels clientID's grant toward audience names for a
// token made through a person's assistant. An unknown or disabled client, or an
// audience it is not granted, names none.
func (r *Registry) AssistantLevels(clientID, audience string) []string {
	c, ok := r.clients[clientID]
	if !ok || !c.Enabled {
		return nil
	}

	for _, g := range c.Grants {
		if g.Audience == audience {
			return slices.Clone(g.AssistantLevels)
		}
	}

	return nil
}

// MayActFrom reports whether clientID may exchange a subject token issued for
// audiences: the client must be known and enabled, and one of the audiences
// must be the client itself or a value it lists under act_from (each principal
// a JWT is meant for names itself in its audience, [RFC 7519 §4.1.3]).
func (r *Registry) MayActFrom(clientID string, audiences []string) bool {
	c, ok := r.clients[clientID]
	if !ok || !c.Enabled {
		return false
	}

	for _, aud := range audiences {
		if aud != "" && (aud == c.ClientID || slices.Contains(c.ActFrom, aud)) {
			return true
		}
	}

	return false
}

// MembershipRequired reports whether the people who log in through the public
// client clientID need a membership in the register. A client that leaves it
// unset — and an unknown client — follows registerWired: required whenever a
// register is configured, never when there is none (fail closed toward the
// register, not toward the baseline).
func (r *Registry) MembershipRequired(clientID string, registerWired bool) bool {
	if c, ok := r.signInClients[clientID]; ok && c.MembershipRequired != nil {
		return *c.MembershipRequired
	}

	return registerWired
}

// RequiresMembershipSomewhere reports whether any enabled sign-in client
// explicitly requires a membership. A deployment with no register configured
// refuses to start with such a client rather than silently minting it the
// baseline.
func (r *Registry) RequiresMembershipSomewhere() bool {
	for _, c := range r.signInClients {
		if c.Enabled && c.MembershipRequired != nil && *c.MembershipRequired {
			return true
		}
	}

	return false
}

// BaselinesNeverMinted names the enabled sign-in clients whose baseline_scopes
// could never be minted: their people need a membership, so the register's
// answer is minted instead. The load refuses a row that says so itself; this
// names the rows that need one because a register is wired and they leave it
// unset.
func (r *Registry) BaselinesNeverMinted(registerWired bool) []string {
	var out []string
	for _, c := range r.SignInClients() {
		if len(c.BaselineScopes) > 0 && r.MembershipRequired(c.ClientID, registerWired) {
			out = append(out, c.ClientID)
		}
	}

	return out
}

// Registered reports whether clientID is an enabled client of either section.
func (r *Registry) Registered(clientID string) bool {
	if c, ok := r.clients[clientID]; ok && c.Enabled {
		return true
	}
	_, ok := r.SignInClient(clientID)

	return ok
}

// SignInClient returns the enabled sign-in client clientID.
func (r *Registry) SignInClient(clientID string) (SignInClient, bool) {
	c, ok := r.signInClients[clientID]
	if !ok || !c.Enabled {
		return SignInClient{}, false
	}

	return c, true
}

// SignInClients returns every enabled sign-in client, ordered by id.
func (r *Registry) SignInClients() []SignInClient {
	out := make([]SignInClient, 0, len(r.signInClients))
	for _, c := range r.signInClients {
		if c.Enabled {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b SignInClient) int { return strings.Compare(a.ClientID, b.ClientID) })

	return out
}

// AuthenticateSignIn checks how a sign-in client proved itself: a confidential
// client must present its own secret, and a public client must present none,
// since it has none [RFC 7591 §2]. presented says whether the request carried a
// secret at all, so an empty one is still a secret presented.
func (r *Registry) AuthenticateSignIn(clientID, secret string, presented bool) (SignInClient, error) {
	// As in Authenticate: the comparison comes first.
	match := r.secretMatches(clientID, secret)

	c, ok := r.SignInClient(clientID)
	if !ok {
		return SignInClient{}, ErrUnknownSignInClient
	}

	if c.Type == ClientPublic {
		if presented {
			return SignInClient{}, ErrBadSecret
		}

		return c, nil
	}

	if !presented || !match {
		return SignInClient{}, ErrBadSecret
	}

	return c, nil
}

// Audiences returns the user audiences of the enabled sign-in clients, each once
// and ordered: every audience this service's own identity answer accepts.
func (r *Registry) Audiences() []string {
	var out []string
	for _, c := range r.signInClients {
		if c.Enabled && !slices.Contains(out, c.Audience) {
			out = append(out, c.Audience)
		}
	}
	slices.Sort(out)

	return out
}

// ValidateRedirectURI confirms that clientID is a known, enabled sign-in client
// and that redirectURI is one of its sign-in returns. Both conditions must hold;
// an error is returned if either fails so callers can reject the request without
// redirecting (open-redirect protection per [RFC 6749 §10.6]).
func (r *Registry) ValidateRedirectURI(clientID, redirectURI string) error {
	c, ok := r.SignInClient(clientID)
	if !ok {
		return ErrUnknownSignInClient
	}
	if !slices.Contains(c.RedirectURIs, redirectURI) {
		return fmt.Errorf("%w: %q", ErrRedirectURINotAllowed, redirectURI)
	}

	return nil
}

// ValidatePostLogoutURI confirms that clientID is a known, enabled sign-in
// client and that redirectURI is one of its sign-out landings, a list of its own
// [OIDC RP-Initiated Logout §3.1]: a login return is not a sign-out landing.
func (r *Registry) ValidatePostLogoutURI(clientID, redirectURI string) error {
	c, ok := r.SignInClient(clientID)
	if !ok {
		return ErrUnknownSignInClient
	}
	if !slices.Contains(c.PostLogoutRedirectURIs, redirectURI) {
		return fmt.Errorf("%w: %q", ErrRedirectURINotAllowed, redirectURI)
	}

	return nil
}

// sameDigest is the constant-time comparison of two digests; a test watches it.
var sameDigest = subtle.ConstantTimeCompare

// secretMatches reports whether presented is the secret of clientID. Digests of
// one length are compared, so neither secret's length changes the work; a client
// with no secret is compared with the zero digest, which no secret has, and
// never matches.
func (r *Registry) secretMatches(clientID, presented string) bool {
	expected, ok := r.secrets[clientID]
	got := sha256.Sum256([]byte(presented))

	return sameDigest(expected[:], got[:]) == 1 && ok
}

// ParseScopeString splits a space-delimited scope string into a slice.
func ParseScopeString(s string) []string {
	return strings.Fields(s)
}
