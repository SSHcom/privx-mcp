package config

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/pmsshintegration/privx-mcp/internal/auth/oauth/wellknown"
	"github.com/pmsshintegration/privx-mcp/internal/utils"
)

// validate checks that all required configuration fields are set and returns
// an error naming any missing fields.
func validate(cfg *Config) error {
	var missing []string

	cfg.Server.PublicURL = strings.TrimSpace(cfg.Server.PublicURL)

	if cfg.PrivXAuth.PrivXBaseURL == "" {
		missing = append(missing, "privx_auth.privx_base_url")
	}

	if cfg.PrivXAuth.RSAKeyFile == "" {
		missing = append(missing, "privx_auth.rsa_key_file")
	}

	if cfg.PrivXAuth.RSAKeyID == "" {
		missing = append(missing, "privx_auth.rsa_key_id")
	}

	if cfg.Permissions.SourceType == "" {
		missing = append(missing, "permissions.source_type")
	}

	mode := cfg.Server.AuthMode
	if mode == "" {
		mode = "oauth"
	}

	switch mode {
	case "oauth":
		if cfg.OAuth.IssuerURL == "" {
			missing = append(missing, "oauth.issuer_url")
		}

		if cfg.OAuth.ExpectedAudience == "" {
			missing = append(missing, "oauth.audience")
		}
	case "m2m", "m2m-jwt", "spiffe":
	default:
		return fmt.Errorf("server.auth_mode must be oauth, m2m, m2m-jwt, or spiffe (got %q)", cfg.Server.AuthMode)
	}

	if cfg.Server.PublicURL == "" {
		missing = append(missing, "server.public_url")
	}

	if len(missing) > 0 {
		return fmt.Errorf("missing required configuration fields: %s", strings.Join(missing, ", "))
	}

	if err := validateHealthURI(cfg.Server.HealthURI); err != nil {
		return err
	}

	level := strings.ToLower(strings.TrimSpace(cfg.Server.LogLevel))
	switch level {
	case "", "error", "warn", "info", "debug":
		if level != "" {
			cfg.Server.LogLevel = level
		}
	default:
		return fmt.Errorf("server.log_level must be one of error, warn, info, debug (got %q)", cfg.Server.LogLevel)
	}

	if cfg.Permissions.SessionCacheTTL < 0 {
		return fmt.Errorf("permissions.session_cache_ttl must be non-negative")
	}

	if cfg.Permissions.RefreshCooldown < 0 {
		return fmt.Errorf("permissions.refresh_cooldown must be non-negative")
	}

	if cfg.OAuth.JWKSCacheTTL < 0 {
		return fmt.Errorf("oauth.jwks_cache_ttl must be non-negative")
	}

	switch cfg.PrivXAuth.SubjectFormat {
	case "plain", "dn":
	default:
		return fmt.Errorf("privx_auth.subject_format must be plain or dn (got %q)", cfg.PrivXAuth.SubjectFormat)
	}

	if cfg.Permissions.RequestWindowSeconds < 0 {
		return fmt.Errorf("permissions.request_window_seconds must be non-negative")
	}

	if cfg.Permissions.MaxRequestsPerWindow < 0 {
		return fmt.Errorf("permissions.max_requests_per_window must be non-negative")
	}

	if cfg.Permissions.MaxedWindowWaitSeconds < 0 {
		return fmt.Errorf("permissions.maxed_window_wait_seconds must be non-negative")
	}

	windowSet := cfg.Permissions.RequestWindowSeconds > 0

	maxSet := cfg.Permissions.MaxRequestsPerWindow > 0
	if windowSet != maxSet {
		return fmt.Errorf("permissions.request_window_seconds and permissions.max_requests_per_window must both be set (> 0) or both be zero")
	}

	if cfg.Permissions.MaxedWindowWaitSeconds > 0 && (!windowSet || !maxSet) {
		return fmt.Errorf("permissions.maxed_window_wait_seconds requires permissions.request_window_seconds and permissions.max_requests_per_window to be set (> 0)")
	}

	waitWithoutRateLimit := cfg.Permissions.MaxedWindowWaitSeconds > 0 && (!windowSet || !maxSet)
	if waitWithoutRateLimit {
		return fmt.Errorf("permissions.maxed_window_wait_seconds requires permissions.request_window_seconds and permissions.max_requests_per_window to be set (> 0)")
	}

	// TLS / public_url scheme consistency.
	// TLS cert and key must be configured together: a half-set pair is almost
	// always a mistake (one forgotten), and ListenAndServeTLS in main only
	// activates when both are set, so a lone value would otherwise be silently
	// ignored.
	tlsCert, tlsKey := cfg.Server.TLSCertFile, cfg.Server.TLSKeyFile

	tlsPairIncomplete := (tlsCert == "") != (tlsKey == "")
	if tlsPairIncomplete {
		return fmt.Errorf(
			"server.tls_cert_file and server.tls_key_file must be set together (got cert=%q key=%q)",
			tlsCert, tlsKey,
		)
	}

	// When TLS is configured on the server itself, verify the cert and key
	// files exist so misconfigurations (e.g. a wrong path) surface at config
	// load rather than failing at startup with an opaque ListenAndServeTLS
	// error. Also enforce that the advertised public_url is https://: it is
	// published verbatim in OAuth metadata
	// (/.well-known/oauth-protected-resource and the DCR stub), where a
	// non-https URL is rejected by MCP clients. The reverse direction is NOT
	// enforced: a https:// public_url with no tls_* vars is a valid
	// TLS-terminated-at-proxy deployment that cannot be distinguished from a
	// misconfiguration using config alone.
	tlsConfigured := tlsCert != "" && tlsKey != ""
	if tlsConfigured {
		if !utils.FileExists(tlsCert) {
			return fmt.Errorf("server.tls_cert_file not found: %q", tlsCert)
		}

		if !utils.FileExists(tlsKey) {
			return fmt.Errorf("server.tls_key_file not found: %q", tlsKey)
		}

		if cfg.Server.PublicURL != "" && !strings.HasPrefix(strings.ToLower(cfg.Server.PublicURL), "https://") {
			return fmt.Errorf(
				"server.public_url must use https:// when server.tls_cert_file and server.tls_key_file are set (got %q)",
				cfg.Server.PublicURL,
			)
		}
	}

	if err := applyM2MIdentityMapper(cfg); err != nil {
		return err
	}

	if err := applyM2MJWT(cfg); err != nil {
		return err
	}

	if mode != "spiffe" {
		if err := spiffeFieldsMustBeEmpty(cfg); err != nil {
			return err
		}
	}

	switch mode {
	case "oauth":
		switch cfg.OAuth.IdentityMappingRule {
		case "as-is", "strip-domain":
		default:
			return fmt.Errorf("oauth.identity_mapping_rule must be as-is or strip-domain (got %q)", cfg.OAuth.IdentityMappingRule)
		}

		if len(cfg.Server.M2MIdentityMapper) > 0 {
			return fmt.Errorf("server.m2m_identity_mapper must be empty when server.auth_mode is oauth")
		}

		if err := m2mJWTMustBeEmpty(cfg); err != nil {
			return err
		}

		if err := validateOAuthHTTPURLs(cfg); err != nil {
			return err
		}

		if (cfg.OAuth.IntrospectionClientID == "") != (cfg.OAuth.IntrospectionClientSecret == "") {
			return fmt.Errorf("oauth.introspection_client_id and oauth.introspection_client_secret must be set together")
		}
	case "m2m":
		if len(cfg.Server.M2MIdentityMapper) == 0 {
			return fmt.Errorf("server.m2m_identity_mapper is required when server.auth_mode is m2m")
		}

		if err := oauthFieldsMustBeEmpty(cfg); err != nil {
			return err
		}

		if err := m2mJWTMustBeEmpty(cfg); err != nil {
			return err
		}

		if err := validatePublicURLScheme(cfg.Server.PublicURL, mode); err != nil {
			return err
		}
	case "m2m-jwt":
		if !cfg.Server.M2MJWTKeySet {
			return fmt.Errorf("server.m2m_jwt_key is required when server.auth_mode is m2m-jwt")
		}

		if len(cfg.Server.M2MJWTIdentityMapper) == 0 {
			return fmt.Errorf("server.m2m_jwt_identity_mapper is required when server.auth_mode is m2m-jwt")
		}

		if len(cfg.Server.M2MIdentityMapper) > 0 {
			return fmt.Errorf("server.m2m_identity_mapper must be empty when server.auth_mode is m2m-jwt")
		}

		if err := oauthFieldsMustBeEmpty(cfg); err != nil {
			return err
		}

		if err := validatePublicURLScheme(cfg.Server.PublicURL, mode); err != nil {
			return err
		}
	case "spiffe":
		if err := cfg.SPIFFE.Validate("spiffe"); err != nil {
			return err
		}

		if cfg.SPIFFE.Username == "" {
			return fmt.Errorf("spiffe.username is required when server.auth_mode is spiffe")
		}

		if len(cfg.SPIFFE.AllowedIDs) == 0 {
			return fmt.Errorf("spiffe.allowed_ids must list at least one client SPIFFE ID when server.auth_mode is spiffe")
		}

		if cfg.Server.TLSCertFile != "" || cfg.Server.TLSKeyFile != "" {
			return fmt.Errorf("server.tls_cert_file and server.tls_key_file must be empty when server.auth_mode is spiffe: the server certificate is the SPIFFE SVID")
		}

		if !PublicURLIsHTTPS(cfg.Server.PublicURL) {
			return fmt.Errorf("server.public_url must use https when server.auth_mode is spiffe (got %q)", cfg.Server.PublicURL)
		}

		if len(cfg.Server.M2MIdentityMapper) > 0 {
			return fmt.Errorf("server.m2m_identity_mapper must be empty when server.auth_mode is spiffe")
		}

		if err := m2mJWTMustBeEmpty(cfg); err != nil {
			return err
		}

		if err := oauthFieldsMustBeEmpty(cfg); err != nil {
			return err
		}
	}

	return nil
}

// PublicURLIsHTTPS reports whether raw is an https URL with a host.
func PublicURLIsHTTPS(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && strings.EqualFold(u.Scheme, "https") && u.Hostname() != ""
}

func validateOAuthHTTPURLs(cfg *Config) error {
	cfg.OAuth.IssuerURL = strings.TrimSpace(cfg.OAuth.IssuerURL)
	cfg.OAuth.JWKSURI = strings.TrimSpace(cfg.OAuth.JWKSURI)

	if _, err := utils.RequireHTTPURL(cfg.OAuth.IssuerURL, cfg.OAuth.AllowHTTP); err != nil {
		return fmt.Errorf("oauth.issuer_url: %w", err)
	}

	if cfg.OAuth.JWKSURI == "" {
		return nil
	}

	if _, err := utils.RequireHTTPURL(cfg.OAuth.JWKSURI, cfg.OAuth.AllowHTTP); err != nil {
		return fmt.Errorf("oauth.jwks_uri: %w", err)
	}

	return nil
}

// spiffeFieldsMustBeEmpty rejects [spiffe] settings in the other auth modes. svid_timeout_seconds always has a value
// after defaults, so it is not checked.
func spiffeFieldsMustBeEmpty(cfg *Config) error {
	set := []string{}
	if cfg.SPIFFE.SocketPath != "" {
		set = append(set, "spiffe.socket_path")
	}

	if cfg.SPIFFE.Username != "" {
		set = append(set, "spiffe.username")
	}

	if len(cfg.SPIFFE.AllowedIDs) > 0 {
		set = append(set, "spiffe.allowed_ids")
	}

	if len(set) == 0 {
		return nil
	}

	return fmt.Errorf("%s must be empty unless server.auth_mode is spiffe", strings.Join(set, ", "))
}

func oauthFieldsMustBeEmpty(cfg *Config) error {
	set := []string{}
	if cfg.OAuth.IssuerURL != "" {
		set = append(set, "oauth.issuer_url")
	}

	if cfg.OAuth.ExpectedAudience != "" {
		set = append(set, "oauth.audience")
	}

	if cfg.OAuth.JWKSURI != "" {
		set = append(set, "oauth.jwks_uri")
	}

	if len(cfg.OAuth.Scopes) > 0 {
		set = append(set, "oauth.scopes")
	}

	if cfg.OAuth.DCRStubClientID != "" {
		set = append(set, "oauth.dcr_stub_client_id")
	}

	if cfg.OAuth.DCRStubClientSecret != "" {
		set = append(set, "oauth.dcr_stub_client_secret")
	}

	if cfg.OAuth.IntrospectionClientID != "" {
		set = append(set, "oauth.introspection_client_id")
	}

	if cfg.OAuth.IntrospectionClientSecret != "" {
		set = append(set, "oauth.introspection_client_secret")
	}

	if len(set) == 0 {
		return nil
	}

	return fmt.Errorf("%s must be empty when server.auth_mode is %s", strings.Join(set, ", "), cfg.Server.AuthMode)
}

func m2mJWTMustBeEmpty(cfg *Config) error {
	set := []string{}
	if cfg.Server.M2MJWTKeySet {
		set = append(set, "server.m2m_jwt_key")
	}

	if len(cfg.Server.M2MJWTIdentityMapper) > 0 {
		set = append(set, "server.m2m_jwt_identity_mapper")
	}

	if cfg.Server.M2MJWTIssuer != "" {
		set = append(set, "server.m2m_jwt_issuer")
	}

	if len(set) == 0 {
		return nil
	}

	return fmt.Errorf("%s must be empty when server.auth_mode is %s", strings.Join(set, ", "), cfg.Server.AuthMode)
}

func validatePublicURLScheme(raw, mode string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("server.public_url %q is not a valid URL", raw)
	}

	switch strings.ToLower(u.Scheme) {
	case "https", "http":
		return nil
	default:
		return fmt.Errorf("server.public_url must use http or https when server.auth_mode is %s (got %q)", mode, raw)
	}
}

// healthURIPattern accepts one or more "/segment" parts of URL-safe characters, so the path is an exact ServeMux
// pattern: no trailing slash (a subtree), no wildcards, no query.
var healthURIPattern = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)+$`)

// reservedPaths are served by the server itself in some auth mode, so the health endpoint may not take them.
var reservedPaths = []string{
	"/mcp",
	wellknown.DCRStubURL,
	wellknown.ProtectedResourceURL,
	wellknown.OAuthMetadataURL,
}

func validateHealthURI(uri string) error {
	if !healthURIPattern.MatchString(uri) {
		return fmt.Errorf("server.health_uri must be a path such as /healthz: segments of letters, digits, '.', '_', '~' or '-', without a trailing slash (got %q)", uri)
	}

	if slices.Contains(reservedPaths, uri) {
		return fmt.Errorf("server.health_uri must not be %s, which the server serves itself", uri)
	}

	return nil
}
