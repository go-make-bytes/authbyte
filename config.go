package authbytecore

import (
	"fmt"
	"strings"
	"time"

	"github.com/gmb-lib/go-authbyte/authclient"
	"github.com/gmb-lib/go-gdpr-audit/gdpr"
	pkconfig "github.com/gmb-lib/go-platform-kit/config"
	"github.com/go-make-bytes/authbyte/identity"
	"github.com/go-make-bytes/authbyte/upstream"

	azugoconfig "azugo.io/azugo/config"
	corecfg "azugo.io/core/config"
	"azugo.io/core/validation"
	"github.com/spf13/viper"
)

// Configuration is the Identity/Auth service configuration.
// Non-secret values come from environment variables (ConfigMaps); secrets are
// loaded from the secret store (Vault) via LoadRemoteSecret and are never baked
// into images.
type Configuration struct {
	*pkconfig.BaseConfiguration `mapstructure:",squash"`

	// IssuerURL is this service's `iss` value / public base.
	IssuerURL string `mapstructure:"issuer_url" validate:"required,url"`
	// JWKSURL overrides the JWKS endpoint used internally to validate tokens.
	// Useful when the public IssuerURL is not reachable from inside the container.
	// Defaults to IssuerURL + "/.well-known/jwks.json".
	JWKSURL string `mapstructure:"jwks_url"`
	// BaseURL is the externally reachable root of this service, used to
	// construct absolute callback URIs (e.g. https://auth.example.com).
	BaseURL string `mapstructure:"base_url" validate:"required,url"`

	// Upstream OIDC login — the generic connector. Any standard OIDC provider
	// is configuration: the authority URL (endpoints resolved from its
	// discovery document unless the explicit *_URL overrides are set), client
	// credentials, scopes, the claim carrying the identity code, and the
	// acr/amr → method/LoA vocabularies. Exactly ONE upstream is configured
	// per deployment; setting OIDCUpstreamAuthorityURL selects the generic
	// connector, otherwise the EPARAKSTS_* variables below select the
	// eParaksts profile (fixed endpoints, bespoke logout, eParaksts
	// vocabularies) — so existing deployments run unchanged.
	OIDCUpstreamAuthorityURL  string `mapstructure:"oidc_upstream_authority_url" validate:"omitempty,url"`
	OIDCUpstreamClientID      string `mapstructure:"oidc_upstream_client_id"`
	OIDCUpstreamClientSecret  string `mapstructure:"oidc_upstream_client_secret"`
	OIDCUpstreamScopes        string `mapstructure:"oidc_upstream_scopes"`
	OIDCUpstreamAuthorizeURL  string `mapstructure:"oidc_upstream_authorize_url" validate:"omitempty,url"`
	OIDCUpstreamTokenURL      string `mapstructure:"oidc_upstream_token_url" validate:"omitempty,url"`
	OIDCUpstreamUserInfoURL   string `mapstructure:"oidc_upstream_userinfo_url" validate:"omitempty,url"`
	OIDCUpstreamEndSessionURL string `mapstructure:"oidc_upstream_end_session_url" validate:"omitempty,url"`
	// OIDCUpstreamClaimSerial names the userinfo claim carrying the person's
	// identity code (default serial_number).
	OIDCUpstreamClaimSerial string `mapstructure:"oidc_upstream_claim_serial"`
	// OIDCUpstreamTrustIdentityCodes says the generic OIDC upstream is trusted to
	// name a person by the identity code it sends; off, its code claim is not
	// read and its people are found by its issuer and their handle. The eParaksts
	// profile is trusted always.
	OIDCUpstreamTrustIdentityCodes bool `mapstructure:"oidc_upstream_trust_identity_codes"`
	// The id_token path. OIDCUpstreamIssuer is the value the provider's id_token
	// `iss` must carry and OIDCUpstreamJWKSURL where its signing keys are
	// published — both discovered from the provider's document unless set here
	// (a provider configured by explicit endpoints has no document to discover
	// them from). With a key set known, every login must carry an id_token that
	// verifies; without one, userinfo alone is read, as before.
	OIDCUpstreamIssuer  string `mapstructure:"oidc_upstream_issuer" validate:"omitempty,url"`
	OIDCUpstreamJWKSURL string `mapstructure:"oidc_upstream_jwks_url" validate:"omitempty,url"`
	// OIDCUpstreamClaimDirectoryID names the claim carrying the person's durable
	// identifier at the provider (default sub; Microsoft Entra ID: oid).
	// OIDCUpstreamClaimAccountStatus names the claim telling a member of the
	// provider's directory from a guest in it (Entra: acct), and
	// OIDCUpstreamAccountStatusGuest the value marking a guest (default 1).
	OIDCUpstreamClaimDirectoryID string `mapstructure:"oidc_upstream_claim_directory_id"`
	// OIDCUpstreamClaimEmail names the claim carrying the person's email address
	// (default email). It is kept only for a person who signs in through a
	// directory and holds no national identity code.
	OIDCUpstreamClaimEmail         string `mapstructure:"oidc_upstream_claim_email"`
	OIDCUpstreamClaimAccountStatus string `mapstructure:"oidc_upstream_claim_account_status"`
	OIDCUpstreamAccountStatusGuest string `mapstructure:"oidc_upstream_account_status_guest"`
	// OIDCUpstreamMethodPolicy maps acr/amr tokens to login methods
	// ("substr=method,substr=method", longest token wins); MethodDefault is
	// the method when nothing matches; MethodsAllowed is the comma-separated
	// set a callback may resolve to (default: exactly the default method).
	OIDCUpstreamMethodPolicy   string `mapstructure:"oidc_upstream_method_policy"`
	OIDCUpstreamMethodDefault  string `mapstructure:"oidc_upstream_method_default"`
	OIDCUpstreamMethodsAllowed string `mapstructure:"oidc_upstream_methods_allowed"`
	// OIDCUpstreamMethodsFederated is the comma-separated set of methods whose
	// sign-out also travels through the provider's end-session endpoint, ending
	// the session the provider keeps in the browser. Default: none — signing
	// out ends this service's session and leaves the provider's alone (a
	// directory provider's session is the person's whole estate). Set, it
	// replaces the profile's own set; the eParaksts profile lists its methods
	// itself and needs nothing here.
	OIDCUpstreamMethodsFederated string `mapstructure:"oidc_upstream_methods_federated"`
	// OIDCUpstreamLoADefault is the assurance level when no LoA-vocabulary
	// token matches (default low; a deployment whose IdP enforces MFA may
	// raise it deliberately).
	OIDCUpstreamLoADefault string `mapstructure:"oidc_upstream_loa_default"`

	// eParaksts upstream login (the eParaksts profile of the connector).
	EparakstsAuthorityURL string `mapstructure:"eparaksts_authority_url" validate:"omitempty,url"`
	EparakstsClientID     string `mapstructure:"eparaksts_client_id"`
	EparakstsClientSecret string `mapstructure:"eparaksts_client_secret"`
	EparakstsRedirectPath string `mapstructure:"eparaksts_redirect_path"`
	EparakstsScopes       string `mapstructure:"eparaksts_scopes"`
	// The acr_values that force a specific login method at Entrust. These MUST
	// differ per method so a sign-in can actually force eParaksts Mobile vs eID
	// Scan (the login-method ↔ signing-identity binding). The concrete URNs
	// depend on the Entrust policy configuration, so they are env-configurable.
	// The eID card through the provider's plugin (legacyEid) has its own; it is
	// sent only where the deployment names legacyEid among the provider's methods
	// (OIDC_UPSTREAM_METHODS_ALLOWED).
	EparakstsACRMobile    string `mapstructure:"eparaksts_acr_mobile"`
	EparakstsACREIDScan   string `mapstructure:"eparaksts_acr_eidscan"`
	EparakstsACRLegacyEID string `mapstructure:"eparaksts_acr_legacy_eid"`
	// EparakstsLogoutIDP is the IdP identifier used for the session-termination
	// (logout) endpoint /trustedx-authserver/{idp}/logout. It differs from the
	// OAuth AS id (lvrtc-eipsign-as); default lvrtc-eipsign-idp. Env-configurable
	// because the demo platform may expose a different IdP id.
	EparakstsLogoutIDP string `mapstructure:"eparaksts_logout_idp"`
	// LoAPolicy overrides the acr/amr → assurance-level mapping. Format:
	// comma-separated `substring=loa` pairs (e.g.
	// "level:high=high,level:substantial=substantial,mobileid=high"). Empty uses
	// the built-in defaults (identity.DefaultLoAPolicy).
	LoAPolicy string `mapstructure:"loa_policy"`

	// Token signing.
	TokenSigningKey string `mapstructure:"token_signing_key"`
	TokenSigningAlg string `mapstructure:"token_signing_alg" validate:"required,oneof=ES256"`
	// AllowEphemeralSigningKey permits running with a generated in-memory signing
	// key when TOKEN_SIGNING_KEY is unset. OFF by default: production fails to
	// start without a real key. Set true only for dev/tests.
	AllowEphemeralSigningKey bool `mapstructure:"allow_ephemeral_signing_key"`
	// SigningKeyReloadInterval, when > 0, polls the TOKEN_SIGNING_KEY secret on
	// this cadence and performs an overlapping rotation when the key changes —
	// no redeploy. 0 disables the reloader.
	SigningKeyReloadInterval time.Duration `mapstructure:"signing_key_reload_interval" validate:"gte=0"`

	// TTLs and leeway (env-configurable; spec decision A-5).
	UserTokenTTL    time.Duration `mapstructure:"user_token_ttl" validate:"required,gt=0"`
	ServiceTokenTTL time.Duration `mapstructure:"service_token_ttl" validate:"required,gt=0"`
	// AppTokenTTL is an AI app's token's lifetime: short, as it is the one token
	// not bound to a key, and an assistant removed is refused at the next refresh.
	AppTokenTTL          time.Duration `mapstructure:"app_token_ttl" validate:"required,gt=0"`
	DPoPProofMaxAge      time.Duration `mapstructure:"dpop_proof_max_age" validate:"required,gt=0"`
	TokenClockSkewLeeway time.Duration `mapstructure:"token_clock_skew_leeway" validate:"gte=0"`

	// SessionTTL is how long one sign-in lasts, counted from the browser's first:
	// a session made later under the same shared session ends no later than it,
	// and refreshes are refused once it has run out, whatever was saved since.
	SessionTTL time.Duration `mapstructure:"session_ttl" validate:"required,gt=0"`

	// Server DPoP-Nonce (required from day one; spec decision A-3).
	DPoPNonceEnabled bool          `mapstructure:"dpop_nonce_enabled"`
	DPoPNonceTTL     time.Duration `mapstructure:"dpop_nonce_ttl" validate:"required,gt=0"`

	// ServiceClientRegistry is the declarative registry document content,
	// loaded from Vault.
	ServiceClientRegistry string `mapstructure:"service_client_registry"`

	// Backing stores. Sessions and login state are kept in the application's
	// cache, configured by azugo's CACHE_* settings.
	PostgresDSN string `mapstructure:"postgres_dsn" validate:"required"`

	// Audit — GDPR personal-data access logging (GDPR-audit) to the access-audit
	// service. OPTIONAL: when AccessAuditURL is empty the GDPR client is not wired
	// and identity-access records are not posted (development). NIS2-audit security
	// telemetry (go-sec-events → SIEM) always emits regardless of these.
	AccessAuditURL       string `mapstructure:"access_audit_url" validate:"omitempty,url"`
	AccessAuditAudience  string `mapstructure:"access_audit_audience"`
	AccessAuditScope     string `mapstructure:"access_audit_scope"`
	AccessAuditOutboxDir string `mapstructure:"access_audit_outbox_dir"`

	// Web eID engine (card login). OPTIONAL: when WebEIDEngineURL is empty the
	// /webeid/* card-login routes are not registered. The Auth service calls the
	// engine's stateless /auth/validate server-to-server (DPoP) using the same
	// outbound service-client as the audit poster (AuditClientID), so that client
	// also needs a grant for WebEIDAudience/WebEIDScope.
	WebEIDEngineURL string `mapstructure:"webeid_engine_url" validate:"omitempty,url"`
	WebEIDAudience  string `mapstructure:"webeid_audience"`
	WebEIDScope     string `mapstructure:"webeid_scope"`

	// Membership-driven scopes. OPTIONAL — this knob selects between the two
	// supported modes. Empty: the service runs STANDALONE — every
	// authenticated person is minted the static baseline scope set (and no
	// tenant); authentication is access. Set: the service runs
	// REGISTER-BACKED — a person with no membership is refused at token
	// issue; the register, not the login, grants access. Choosing a mode is
	// choosing that access-control behaviour. When set, every user-token issue asks
	// the membership register for the person's scopes instead: the first
	// login claims their pending invitation, and the resolved group:level set
	// is minted into the token. A person with no membership is refused — the
	// register, not the login, grants access. RolebyteURL is the register's
	// SIGN-IN listener (its own port, reachable from this service alone). Each
	// call carries a token this service mints itself, naming the person and
	// AuditClientID as the acting client, proven with the outbound client's key:
	// no registry grant is needed, and none may give membership:claim or
	// membership:resolve to any client.
	RolebyteURL      string `mapstructure:"rolebyte_url" validate:"omitempty,url"`
	RolebyteAudience string `mapstructure:"rolebyte_audience"`
	// AuditClientID / AuditClientSecret authenticate this service's OUTBOUND
	// client-credentials hop to its own /token endpoint, minting the DPoP-bound
	// service token used to call access-audit. AuditClientID MUST be a registered
	// service client (SERVICE_CLIENT_REGISTRY) with a grant for
	// AccessAuditAudience/AccessAuditScope; the secret must match that client's.
	AuditClientID     string `mapstructure:"audit_client_id"`
	AuditClientSecret string `mapstructure:"audit_client_secret"`
	// AuditIssuerURL overrides the issuer base used for the outbound token mint
	// (defaults to IssuerURL). Set it to an internally-reachable URL when the
	// public issuer is not reachable from inside the pod.
	AuditIssuerURL string `mapstructure:"audit_issuer_url" validate:"omitempty,url"`

	// The sign-in page, shown to a client whose request names no way.
	//
	// OIDCUpstreamDisplayName names the generic provider's way on the page; unset,
	// the page names it in the person's language as their organisation's sign-in.
	OIDCUpstreamDisplayName string `mapstructure:"oidc_upstream_display_name"`
	// SignInOperatorName names who runs this sign-in at the page's foot; unset,
	// the page has no foot line. SignInOperatorMarkFile is an SVG shown beside it.
	SignInOperatorName     string `mapstructure:"sign_in_operator_name"`
	SignInOperatorMarkFile string `mapstructure:"sign_in_operator_mark_file"`
	// SignInRateLimit is how many sign-in requests one address may make in each
	// SignInRateWindow; 0 turns the limit off.
	SignInRateLimit  int           `mapstructure:"sign_in_rate_limit" validate:"gte=0"`
	SignInRateWindow time.Duration `mapstructure:"sign_in_rate_window" validate:"gt=0"`
	// SignInQuietRateLimit is the same for the quiet asks (prompt=none), which
	// every single sign-on application sends by itself and which count apart.
	SignInQuietRateLimit int `mapstructure:"sign_in_quiet_rate_limit" validate:"gte=0"`

	// Development conveniences (off by default).
	//
	// DemoDir, when set, serves the static demo SPA from that directory under
	// /demo (same-origin, so the browser can read the DPoP-Nonce header).
	DemoDir string `mapstructure:"demo_dir"`

	// upstreamsGiven is set when the composing program passed its own upstream
	// providers (WithUpstreams): the upstream settings are then not read, so
	// their one-family rule does not apply.
	upstreamsGiven bool
}

// SignInQuietRate is the limit on the quiet asks (prompt=none), per client
// address, in azugo's terms.
func (c *Configuration) SignInQuietRate() *azugoconfig.RateLimit {
	return &azugoconfig.RateLimit{
		Enabled:  c.SignInQuietRateLimit > 0,
		Strategy: "fixed-window",
		Limit:    c.SignInQuietRateLimit,
		Window:   c.SignInRateWindow,
	}
}

// SignInRate is the sign-in routes' limit, per client address, in azugo's terms.
func (c *Configuration) SignInRate() *azugoconfig.RateLimit {
	return &azugoconfig.RateLimit{
		Enabled:  c.SignInRateLimit > 0,
		Strategy: "fixed-window",
		Limit:    c.SignInRateLimit,
		Window:   c.SignInRateWindow,
	}
}

// NewConfiguration returns a new configuration.
func NewConfiguration() *Configuration {
	return &Configuration{
		BaseConfiguration: pkconfig.New(),
	}
}

// Bind registers defaults and environment-variable bindings.
//
// ServerCore/Core/Loaded (the azugo + core Configurable contract) and the
// standard fleet env (SERVICE_NAME, ENVIRONMENT, OTEL_*, BROKER_*) are inherited
// from the embedded go-platform-kit BaseConfiguration.
func (c *Configuration) Bind(_ string, v *viper.Viper) {
	c.BaseConfiguration.Bind("", v)

	v.SetDefault("token_signing_alg", "ES256")
	v.SetDefault("user_token_ttl", 15*time.Minute)
	v.SetDefault("service_token_ttl", 5*time.Minute)
	v.SetDefault("app_token_ttl", 5*time.Minute)
	v.SetDefault("session_ttl", 12*time.Hour)
	v.SetDefault("dpop_proof_max_age", 60*time.Second)
	v.SetDefault("token_clock_skew_leeway", 30*time.Second)
	v.SetDefault("dpop_nonce_enabled", true)
	v.SetDefault("dpop_nonce_ttl", 5*time.Minute)
	// Identification + the sign-identity profile: capturing the person's
	// signing capabilities at login is the default; override EPARAKSTS_SCOPES
	// without the profile scope to turn capability capture off.
	v.SetDefault("eparaksts_scopes",
		"urn:lvrtc:fpeil:aa urn:safelayer:eidas:sign:identity:profile")
	v.SetDefault("eparaksts_redirect_path", "/callback")
	v.SetDefault("base_url", "http://localhost:8080")
	// Distinct, method-forcing acr_values flow URNs (request side), per the
	// eParaksts OAuth2 docs. These differ from the response-side `amr`
	// (`...adaptive:methods:mobileid` / `...:mobile-eid`). Override per environment.
	v.SetDefault("eparaksts_acr_mobile", "urn:eparaksts:authentication:flow:mobileid")
	v.SetDefault("eparaksts_acr_eidscan", "urn:eparaksts:authentication:flow:mobile-eid")
	v.SetDefault("eparaksts_acr_legacy_eid", "urn:eparaksts:authentication:flow:sc_plugin")
	v.SetDefault("eparaksts_logout_idp", upstream.EParakstsDefaultLogoutIDP)
	v.SetDefault("sign_in_rate_limit", 60)
	// An office of fifty people behind one address, each with four applications
	// opened within a minute, sends two hundred quiet asks.
	v.SetDefault("sign_in_quiet_rate_limit", 300)
	v.SetDefault("sign_in_rate_window", time.Minute)

	// Audit (GDPR-audit) defaults; AccessAuditURL stays empty (feature off) until set.
	v.SetDefault("access_audit_audience", "svc:access-audit")
	v.SetDefault("access_audit_scope", "access-audit:write")
	v.SetDefault("audit_client_id", "svc:authbyte-core")

	// Web eID (card login) defaults; WebEIDEngineURL stays empty (routes off) until set.
	v.SetDefault("webeid_audience", "svc:web-eid")
	v.SetDefault("webeid_scope", "webeid:validate")

	// Membership-driven scopes; RolebyteURL stays empty (static scopes) until set.
	v.SetDefault("rolebyte_audience", "svc:rolebyte")

	// Secrets from the secret store (Vault agent → <NAME>_FILE).
	loadSecret(v, "oidc_upstream_client_secret", "OIDC_UPSTREAM_CLIENT_SECRET")
	loadSecret(v, "eparaksts_client_secret", "EPARAKSTS_CLIENT_SECRET")
	loadSecret(v, "token_signing_key", "TOKEN_SIGNING_KEY")
	loadSecret(v, "service_client_registry", "SERVICE_CLIENT_REGISTRY")
	loadSecret(v, "postgres_dsn", "POSTGRES_DSN")
	loadSecret(v, "audit_client_secret", "AUDIT_CLIENT_SECRET")

	_ = v.BindEnv("issuer_url", "AUTH_ISSUER_URL")
	_ = v.BindEnv("jwks_url", "AUTH_JWKS_URL")
	_ = v.BindEnv("oidc_upstream_authority_url", "OIDC_UPSTREAM_AUTHORITY_URL")
	_ = v.BindEnv("oidc_upstream_client_id", "OIDC_UPSTREAM_CLIENT_ID")
	_ = v.BindEnv("oidc_upstream_client_secret", "OIDC_UPSTREAM_CLIENT_SECRET")
	_ = v.BindEnv("oidc_upstream_scopes", "OIDC_UPSTREAM_SCOPES")
	_ = v.BindEnv("oidc_upstream_authorize_url", "OIDC_UPSTREAM_AUTHORIZE_URL")
	_ = v.BindEnv("oidc_upstream_token_url", "OIDC_UPSTREAM_TOKEN_URL")
	_ = v.BindEnv("oidc_upstream_userinfo_url", "OIDC_UPSTREAM_USERINFO_URL")
	_ = v.BindEnv("oidc_upstream_end_session_url", "OIDC_UPSTREAM_END_SESSION_URL")
	_ = v.BindEnv("oidc_upstream_claim_serial", "OIDC_UPSTREAM_CLAIM_SERIAL")
	_ = v.BindEnv("oidc_upstream_trust_identity_codes", "OIDC_UPSTREAM_TRUST_IDENTITY_CODES")
	_ = v.BindEnv("oidc_upstream_issuer", "OIDC_UPSTREAM_ISSUER")
	_ = v.BindEnv("oidc_upstream_jwks_url", "OIDC_UPSTREAM_JWKS_URL")
	_ = v.BindEnv("oidc_upstream_claim_directory_id", "OIDC_UPSTREAM_CLAIM_DIRECTORY_ID")
	_ = v.BindEnv("oidc_upstream_claim_email", "OIDC_UPSTREAM_CLAIM_EMAIL")
	_ = v.BindEnv("oidc_upstream_claim_account_status", "OIDC_UPSTREAM_CLAIM_ACCOUNT_STATUS")
	_ = v.BindEnv("oidc_upstream_account_status_guest", "OIDC_UPSTREAM_ACCOUNT_STATUS_GUEST")
	_ = v.BindEnv("oidc_upstream_method_policy", "OIDC_UPSTREAM_METHOD_POLICY")
	_ = v.BindEnv("oidc_upstream_method_default", "OIDC_UPSTREAM_METHOD_DEFAULT")
	_ = v.BindEnv("oidc_upstream_methods_allowed", "OIDC_UPSTREAM_METHODS_ALLOWED")
	_ = v.BindEnv("oidc_upstream_methods_federated", "OIDC_UPSTREAM_METHODS_FEDERATED")
	_ = v.BindEnv("oidc_upstream_loa_default", "OIDC_UPSTREAM_LOA_DEFAULT")
	_ = v.BindEnv("oidc_upstream_display_name", "OIDC_UPSTREAM_DISPLAY_NAME")
	_ = v.BindEnv("sign_in_operator_name", "SIGN_IN_OPERATOR_NAME")
	_ = v.BindEnv("sign_in_operator_mark_file", "SIGN_IN_OPERATOR_MARK_FILE")
	_ = v.BindEnv("sign_in_rate_limit", "SIGN_IN_RATE_LIMIT")
	_ = v.BindEnv("sign_in_quiet_rate_limit", "SIGN_IN_QUIET_RATE_LIMIT")
	_ = v.BindEnv("sign_in_rate_window", "SIGN_IN_RATE_WINDOW")
	_ = v.BindEnv("eparaksts_authority_url", "EPARAKSTS_AUTHORITY_URL")
	_ = v.BindEnv("eparaksts_client_id", "EPARAKSTS_CLIENT_ID")
	_ = v.BindEnv("eparaksts_client_secret", "EPARAKSTS_CLIENT_SECRET")
	_ = v.BindEnv("base_url", "BASE_URL")
	_ = v.BindEnv("eparaksts_redirect_path", "EPARAKSTS_REDIRECT_PATH")
	_ = v.BindEnv("eparaksts_scopes", "EPARAKSTS_SCOPES")
	_ = v.BindEnv("eparaksts_acr_mobile", "EPARAKSTS_ACR_MOBILE")
	_ = v.BindEnv("eparaksts_acr_eidscan", "EPARAKSTS_ACR_EIDSCAN")
	_ = v.BindEnv("eparaksts_acr_legacy_eid", "EPARAKSTS_ACR_LEGACY_EID")
	_ = v.BindEnv("eparaksts_logout_idp", "EPARAKSTS_LOGOUT_IDP")
	_ = v.BindEnv("loa_policy", "LOA_POLICY")
	_ = v.BindEnv("token_signing_key", "TOKEN_SIGNING_KEY")
	_ = v.BindEnv("token_signing_alg", "TOKEN_SIGNING_ALG")
	_ = v.BindEnv("allow_ephemeral_signing_key", "ALLOW_EPHEMERAL_SIGNING_KEY")
	_ = v.BindEnv("signing_key_reload_interval", "SIGNING_KEY_RELOAD_INTERVAL")
	_ = v.BindEnv("user_token_ttl", "USER_TOKEN_TTL")
	_ = v.BindEnv("service_token_ttl", "SERVICE_TOKEN_TTL")
	_ = v.BindEnv("app_token_ttl", "APP_TOKEN_TTL")
	_ = v.BindEnv("session_ttl", "SESSION_TTL")
	_ = v.BindEnv("dpop_proof_max_age", "DPOP_PROOF_MAX_AGE")
	_ = v.BindEnv("token_clock_skew_leeway", "TOKEN_CLOCK_SKEW_LEEWAY")
	_ = v.BindEnv("dpop_nonce_enabled", "DPOP_NONCE_ENABLED")
	_ = v.BindEnv("dpop_nonce_ttl", "DPOP_NONCE_TTL")
	_ = v.BindEnv("service_client_registry", "SERVICE_CLIENT_REGISTRY")
	_ = v.BindEnv("postgres_dsn", "POSTGRES_DSN")
	// The session store is the application's cache (CACHE_TYPE, CACHE_CONNECTION,
	// CACHE_PASSWORD_FILE, CACHE_KEY_PREFIX). Client-side caching stays off: the
	// store never reads through it, and a server or user that refuses it would
	// refuse the whole connection.
	v.SetDefault("cache.client_cache", false)
	_ = v.BindEnv("demo_dir", "DEMO_DIR")

	_ = v.BindEnv("access_audit_url", "ACCESS_AUDIT_URL")
	_ = v.BindEnv("access_audit_audience", "ACCESS_AUDIT_AUDIENCE")
	_ = v.BindEnv("access_audit_scope", "ACCESS_AUDIT_SCOPE")
	_ = v.BindEnv("access_audit_outbox_dir", "ACCESS_AUDIT_OUTBOX_DIR")
	_ = v.BindEnv("webeid_engine_url", "WEBEID_ENGINE_URL")
	_ = v.BindEnv("webeid_audience", "WEBEID_AUDIENCE")
	_ = v.BindEnv("webeid_scope", "WEBEID_SCOPE")
	_ = v.BindEnv("rolebyte_url", "ROLEBYTE_URL")
	_ = v.BindEnv("rolebyte_audience", "ROLEBYTE_AUDIENCE")
	_ = v.BindEnv("audit_client_id", "AUDIT_CLIENT_ID")
	_ = v.BindEnv("audit_client_secret", "AUDIT_CLIENT_SECRET")
	_ = v.BindEnv("audit_issuer_url", "AUDIT_ISSUER_URL")
}

// loadSecret loads a secret from the remote secret store and registers it as a
// default (so an explicit env var still overrides it).
func loadSecret(v *viper.Viper, key, name string) {
	if secret, err := corecfg.LoadRemoteSecret(name); err == nil && secret != "" {
		v.SetDefault(key, secret)
	}
}

// Validate validates the configuration. The base config validates the standard
// fleet env (and recurses into the embedded Azugo config + Telemetry/Broker);
// valid.Struct(c) then covers the service-specific fields.
// issuerIdentifier is the issuer as discovery, every return to the browser and
// every token state it: the configured address without a trailing slash, so
// the three never differ.
func issuerIdentifier(raw string) string {
	return strings.TrimSuffix(strings.TrimSpace(raw), "/")
}

func (c *Configuration) Validate(valid *validation.Validate) error {
	if err := refuseEmptyFileSecret("CACHE_PASSWORD", c.Cache.Password); err != nil {
		return err
	}
	if err := c.BaseConfiguration.Validate(valid); err != nil {
		return err
	}
	if err := valid.Struct(c); err != nil {
		return err
	}
	c.IssuerURL = issuerIdentifier(c.IssuerURL)
	if c.upstreamsGiven {
		return nil
	}

	return c.validateUpstream()
}

// validateUpstream holds the one-upstream rule. Exactly one upstream provider
// per deployment: the generic connector (OIDC_UPSTREAM_AUTHORITY_URL, or a full
// explicit endpoint set) or the eParaksts profile (EPARAKSTS_AUTHORITY_URL).
// Fail closed at startup — an authorization server with no upstream cannot log
// anyone in, and one with two configured would have to pick silently, which is
// how a misconfiguration goes unnoticed until somebody logs in through the wrong
// provider. A deployment that needs several providers side by side is a
// different composition of this service, configured as a list, not two families
// of variables.
func (c *Configuration) validateUpstream() error {
	genericByEndpoints := c.OIDCUpstreamAuthorizeURL != "" && c.OIDCUpstreamTokenURL != "" && c.OIDCUpstreamUserInfoURL != ""
	generic := c.OIDCUpstreamAuthorityURL != "" || genericByEndpoints
	eparaksts := c.EparakstsAuthorityURL != ""
	switch {
	case !generic && !eparaksts:
		return fmt.Errorf("no upstream identity provider configured: set OIDC_UPSTREAM_AUTHORITY_URL (generic OIDC) or EPARAKSTS_AUTHORITY_URL (eParaksts profile)")
	case generic && eparaksts:
		return fmt.Errorf("two upstream identity providers are configured (OIDC_UPSTREAM_* and EPARAKSTS_*): this service runs exactly one — unset one family")
	case generic && c.OIDCUpstreamClientID == "":
		return fmt.Errorf("OIDC_UPSTREAM_CLIENT_ID is required with the generic OIDC upstream")
	case !generic && eparaksts && c.EparakstsClientID == "":
		return fmt.Errorf("EPARAKSTS_CLIENT_ID is required with the eParaksts upstream")
	// A claim named for a provider whose codes are not read would be a setting
	// someone believes is in force, and a deployment that matched people by it
	// would quietly stop doing so.
	case generic && c.OIDCUpstreamClaimSerial != "" && !c.OIDCUpstreamTrustIdentityCodes:
		return fmt.Errorf("OIDC_UPSTREAM_CLAIM_SERIAL names an identity-code claim, but the generic OIDC upstream is not trusted with identity codes, so the claim is never read: set OIDC_UPSTREAM_TRUST_IDENTITY_CODES=true for a provider that verified the people it signs in, or unset the claim")
	}

	return nil
}

// UpstreamConfig resolves which upstream provider this deployment runs and
// returns its connector configuration. The generic connector
// (OIDC_UPSTREAM_*) wins when configured; otherwise the EPARAKSTS_* variables
// select the eParaksts profile, byte-identical to what those deployments have
// always run. Vocabulary and claim overrides apply to either profile.
func (c *Configuration) UpstreamConfig() upstream.Config {
	var cfg upstream.Config
	if c.OIDCUpstreamAuthorityURL != "" ||
		(c.OIDCUpstreamAuthorizeURL != "" && c.OIDCUpstreamTokenURL != "" && c.OIDCUpstreamUserInfoURL != "") {
		cfg = upstream.Config{
			AuthorityURL:  c.OIDCUpstreamAuthorityURL,
			ClientID:      c.OIDCUpstreamClientID,
			ClientSecret:  c.OIDCUpstreamClientSecret,
			Scopes:        splitSpaceList(c.OIDCUpstreamScopes),
			AuthorizeURL:  c.OIDCUpstreamAuthorizeURL,
			TokenURL:      c.OIDCUpstreamTokenURL,
			UserInfoURL:   c.OIDCUpstreamUserInfoURL,
			EndSessionURL: c.OIDCUpstreamEndSessionURL,
			Issuer:        c.OIDCUpstreamIssuer,
			JWKSURL:       c.OIDCUpstreamJWKSURL,
			MethodDefault: "upstream",

			TrustIdentityCodes: c.OIDCUpstreamTrustIdentityCodes,
		}
	} else {
		cfg = upstream.EParakstsProfile(c.EparakstsAuthorityURL, c.EparakstsLogoutIDP)
		cfg.ClientID = c.EparakstsClientID
		cfg.ClientSecret = c.EparakstsClientSecret
		if s := splitSpaceList(c.EparakstsScopes); len(s) > 0 {
			cfg.Scopes = s
		}
	}

	// Deployment overrides, profile-independent.
	if c.OIDCUpstreamClaimSerial != "" {
		cfg.ClaimSerial = c.OIDCUpstreamClaimSerial
	}
	cfg.ClaimDirectoryID = c.OIDCUpstreamClaimDirectoryID
	cfg.ClaimEmail = c.OIDCUpstreamClaimEmail
	cfg.ClaimAccountStatus = c.OIDCUpstreamClaimAccountStatus
	cfg.AccountStatusGuest = c.OIDCUpstreamAccountStatusGuest
	cfg.ClockSkewLeeway = c.TokenClockSkewLeeway
	if m := parsePairs(c.OIDCUpstreamMethodPolicy); len(m) > 0 {
		cfg.MethodPolicy = m
	}
	if c.OIDCUpstreamMethodDefault != "" {
		cfg.MethodDefault = c.OIDCUpstreamMethodDefault
	}
	if l := splitList(c.OIDCUpstreamMethodsAllowed); len(l) > 0 {
		cfg.MethodsAllowed = l
	}
	if l := splitList(c.OIDCUpstreamMethodsFederated); len(l) > 0 {
		cfg.MethodsFederated = l
	}
	if lp := c.LoAPolicyMap(); len(lp) > 0 {
		cfg.LoAPolicy = lp
	}
	if c.OIDCUpstreamLoADefault != "" {
		cfg.LoADefault = c.OIDCUpstreamLoADefault
	}

	return cfg
}

// splitSpaceList splits a scope-style list on spaces and/or commas.
func splitSpaceList(s string) []string {
	out := make([]string, 0, 4)
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == ',' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}

	return out
}

// parsePairs parses "key=value,key=value" into a map (empty on none).
func parsePairs(s string) map[string]string {
	out := make(map[string]string)
	for _, pair := range strings.Split(s, ",") {
		if k, v, ok := strings.Cut(strings.TrimSpace(pair), "="); ok {
			if k, v = strings.TrimSpace(k), strings.TrimSpace(v); k != "" && v != "" {
				out[k] = v
			}
		}
	}

	return out
}

// jwksURL returns the JWKS endpoint to use for inbound token validation.
// If AUTH_JWKS_URL is set it is used directly; otherwise the URL is derived
// from IssuerURL so the service can reach its own JWKS from inside the container.
func (c *Configuration) jwksURL() string {
	if u := strings.TrimSpace(c.JWKSURL); u != "" {
		return u
	}

	return strings.TrimSuffix(c.IssuerURL, "/") + "/.well-known/jwks.json"
}

// CallbackPath returns the URL path on which the eParaksts callback is served,
// always with a leading slash.
func (c *Configuration) CallbackPath() string {
	p := strings.TrimSpace(c.EparakstsRedirectPath)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}

	return p
}

// upstreamEntry is the one upstream the settings describe, as the set's only
// entry: on the callback path, named on the page as the deployment names it,
// asked for each method in the eParaksts words the settings give, and holding
// every sign-in the deployment has stored.
func (c *Configuration) upstreamEntry(p *upstream.Provider) upstream.Entry {
	name := "eparaksts"
	if c.OIDCUpstreamAuthorityURL != "" ||
		(c.OIDCUpstreamAuthorizeURL != "" && c.OIDCUpstreamTokenURL != "" && c.OIDCUpstreamUserInfoURL != "") {
		name = "oidc"
	}
	acr := map[string]string{}
	for _, m := range p.Methods() {
		if v := c.ACRForMethod(m); v != "" {
			acr[m] = v
		}
	}

	return upstream.Entry{
		Name:        name,
		Provider:    p,
		ReturnPath:  c.CallbackPath(),
		DisplayName: c.OIDCUpstreamDisplayName,
		ACR:         acr,
		HoldsStored: true,
	}
}

// ScopeList returns the configured eParaksts scopes.
func (c *Configuration) ScopeList() []string {
	return splitList(c.EparakstsScopes)
}

// ACRForMethod returns the Entrust acr_values that force the given login method
// at a sign-in. Distinct values per method are what make the login-method ↔
// signing-flow binding enforceable: Entrust can only force the requested method
// if each maps to its own acr.
func (c *Configuration) ACRForMethod(method string) string {
	switch method {
	case identity.LoginEParakstsMobile:
		return c.EparakstsACRMobile
	case identity.LoginEIDScan:
		return c.EparakstsACREIDScan
	case identity.LoginLegacyEID:
		return c.EparakstsACRLegacyEID
	case identity.LoginWebEID:
		// Web eID card login is not an Entrust method, so it has no acr_values:
		// the card is read on this service's own sign-in page.
		return ""
	default:
		// The "eid" sentinel and any other name has none: no provider allows it.
		return ""
	}
}

// LoAPolicyMap parses LoAPolicy ("substr=loa,substr=loa") into a map. An empty
// or malformed-only value yields an empty map, so NewResolver falls back to the
// built-in defaults.
func (c *Configuration) LoAPolicyMap() map[string]string {
	out := make(map[string]string)
	for _, pair := range strings.Split(c.LoAPolicy, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		if k, v, ok := strings.Cut(pair, "="); ok {
			if k, v = strings.TrimSpace(k), strings.TrimSpace(v); k != "" && v != "" {
				out[k] = v
			}
		}
	}

	return out
}

func splitList(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}

	return out
}

// AuthClientConfig builds the auth-client configuration the service uses to
// protect its own endpoints (validating user tokens). It never calls out, so
// no client id/secret is needed. The audiences it accepts are the registry's
// sign-in clients', set at the start (inboundAuthConfig).
func (c *Configuration) AuthClientConfig() *authclient.Configuration {
	return &authclient.Configuration{
		IssuerURL:                c.IssuerURL,
		JWKSURL:                  c.jwksURL(),
		JWKSCacheTTL:             10 * time.Minute,
		ServiceTokenEarlyRefresh: 30 * time.Second,
		DPoPProofMaxAge:          c.DPoPProofMaxAge,
		TokenClockSkewLeeway:     c.TokenClockSkewLeeway,
		DPoPReplayBackend:        authclient.ReplayBackendMemory,
		DPoPNonceEnabled:         c.DPoPNonceEnabled,
		DPoPNonceTTL:             c.DPoPNonceTTL,
		RequireDPoP:              true,
	}
}

// AccessAuditEnabled reports whether GDPR (GDPR-audit) access logging is wired
// (i.e. ACCESS_AUDIT_URL is set).
func (c *Configuration) AccessAuditEnabled() bool {
	return strings.TrimSpace(c.AccessAuditURL) != ""
}

// WebEIDEnabled reports whether the Web eID card-login routes are wired (i.e.
// WEBEID_ENGINE_URL is set).
func (c *Configuration) WebEIDEnabled() bool {
	return strings.TrimSpace(c.WebEIDEngineURL) != ""
}

// RolebyteEnabled reports whether user-token scopes come from the membership
// register (ROLEBYTE_URL set) instead of the static baseline.
func (c *Configuration) RolebyteEnabled() bool {
	return strings.TrimSpace(c.RolebyteURL) != ""
}

// auditIssuer returns the issuer base used for the outbound audit token mint.
func (c *Configuration) auditIssuer() string {
	if u := strings.TrimSpace(c.AuditIssuerURL); u != "" {
		return u
	}

	return c.IssuerURL
}

// AuditAuthClientConfig builds the OUTBOUND auth-client configuration the audit
// Poster uses to mint DPoP-bound service tokens (client-credentials against this
// service's own /token) for calling access-audit. It names no audience of its
// own: that is read only for tokens a service takes in, and this client only
// sends, each call to its own audience.
func (c *Configuration) AuditAuthClientConfig() *authclient.Configuration {
	return &authclient.Configuration{
		IssuerURL:                c.auditIssuer(),
		JWKSURL:                  c.jwksURL(),
		JWKSCacheTTL:             10 * time.Minute,
		ServiceClientID:          c.AuditClientID,
		ServiceClientSecret:      c.AuditClientSecret,
		ServiceTokenEarlyRefresh: 30 * time.Second,
		DPoPProofMaxAge:          c.DPoPProofMaxAge,
		TokenClockSkewLeeway:     c.TokenClockSkewLeeway,
		DPoPReplayBackend:        authclient.ReplayBackendMemory,
		DPoPNonceEnabled:         c.DPoPNonceEnabled,
		DPoPNonceTTL:             c.DPoPNonceTTL,
		RequireDPoP:              true,
	}
}

// GDPRConfig builds the go-gdpr-audit client configuration from the audit
// settings, with the library's default resilience knobs.
func (c *Configuration) GDPRConfig() gdpr.Configuration {
	return gdpr.Configuration{
		Endpoint:         c.AccessAuditURL,
		Audience:         c.AccessAuditAudience,
		Scope:            c.AccessAuditScope,
		Timeout:          gdpr.DefaultTimeout,
		OutboxCapacity:   gdpr.DefaultOutboxCapacity,
		RetryBackoff:     gdpr.DefaultRetryBackoff,
		BreakerThreshold: gdpr.DefaultBreakerThreshold,
		BreakerCooldown:  gdpr.DefaultBreakerCooldown,
	}
}
