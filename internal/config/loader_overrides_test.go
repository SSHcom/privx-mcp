package config

import (
	"strings"
	"testing"
	"time"
)

func TestApplyOAuthEnvOverrides(t *testing.T) {
	t.Setenv("SERVER_PUBLIC_URL", "https://mcp.example.com")
	t.Setenv("PRIVX_API_OAUTH_CLIENT_ID", "privx-external")
	t.Setenv("PRIVX_API_OAUTH_CLIENT_SECRET", "oauth-secret")
	t.Setenv("PRIVX_API_CLIENT_ID", "api-client")
	t.Setenv("PRIVX_API_CLIENT_SECRET", "api-secret")
	t.Setenv("PRIVX_CA_CERT", "/tmp/ca.pem")
	t.Setenv("OAUTH_ID_CLAIM_FIELD", "email")
	t.Setenv("OAUTH_ID_MAPPING_RULE", "as-is")
	t.Setenv("OAUTH_ISSUER_URL", "https://login.example.com")
	t.Setenv("OAUTH_ALLOW_HTTP", "true")
	t.Setenv("OAUTH_SCOPES", "openid,profile,email")
	t.Setenv("OAUTH_AUDIENCE", "api://mcp-audience")
	t.Setenv("OAUTH_DCR_STUB_CLIENT_ID", "dcr-client-id")
	t.Setenv("OAUTH_DCR_STUB_CLIENT_SECRET", "dcr-client-secret")
	t.Setenv("OAUTH_INTROSPECTION_CLIENT_ID", " intro-client ")
	t.Setenv("OAUTH_INTROSPECTION_CLIENT_SECRET", "intro-secret")

	cfg := &Config{}
	if err := applyEnvOverrides(cfg); err != nil {
		t.Fatal(err)
	}

	if cfg.Server.PublicURL != "https://mcp.example.com" {
		t.Fatalf("public_url mismatch: %q", cfg.Server.PublicURL)
	}
	if cfg.OAuth.IssuerURL != "https://login.example.com" {
		t.Fatalf("issuer mismatch: %q", cfg.OAuth.IssuerURL)
	}
	if !cfg.OAuth.AllowHTTP {
		t.Fatal("AllowHTTP = false, want true")
	}
	if cfg.OAuth.IdentityClaimField != "email" {
		t.Fatalf("claim_field mismatch: %q", cfg.OAuth.IdentityClaimField)
	}
	if cfg.OAuth.IdentityMappingRule != "as-is" {
		t.Fatalf("mapping_rule mismatch: %q", cfg.OAuth.IdentityMappingRule)
	}
	if cfg.PrivXAuth.APIOAuthClientID != "privx-external" {
		t.Fatalf("auth api oauth client_id mismatch: %q", cfg.PrivXAuth.APIOAuthClientID)
	}
	if cfg.PrivXAuth.APIOAuthClientSecret != "oauth-secret" {
		t.Fatalf("auth api oauth client_secret mismatch: %q", cfg.PrivXAuth.APIOAuthClientSecret)
	}
	if cfg.PrivXAuth.APIClientID != "api-client" {
		t.Fatalf("auth api client_id mismatch: %q", cfg.PrivXAuth.APIClientID)
	}
	if cfg.PrivXAuth.APIClientSecret != "api-secret" {
		t.Fatalf("auth api client_secret mismatch: %q", cfg.PrivXAuth.APIClientSecret)
	}
	if cfg.PrivXAuth.CACert != "/tmp/ca.pem" {
		t.Fatalf("auth ca_cert mismatch: %q", cfg.PrivXAuth.CACert)
	}
	if cfg.OAuth.ExpectedAudience != "api://mcp-audience" {
		t.Fatalf("audience mismatch: %q", cfg.OAuth.ExpectedAudience)
	}
	if len(cfg.OAuth.Scopes) != 3 {
		t.Fatalf("expected 3 scopes, got %d", len(cfg.OAuth.Scopes))
	}
	if cfg.OAuth.DCRStubClientID != "dcr-client-id" {
		t.Fatalf("dcr client id mismatch: %q", cfg.OAuth.DCRStubClientID)
	}
	if cfg.OAuth.DCRStubClientSecret != "dcr-client-secret" {
		t.Fatalf("dcr client secret mismatch: %q", cfg.OAuth.DCRStubClientSecret)
	}
	if cfg.OAuth.IntrospectionClientID != "intro-client" {
		t.Fatalf("introspection client id mismatch: %q", cfg.OAuth.IntrospectionClientID)
	}
	if cfg.OAuth.IntrospectionClientSecret != "intro-secret" {
		t.Fatalf("introspection client secret mismatch: %q", cfg.OAuth.IntrospectionClientSecret)
	}
}

func TestApplyOAuthScopesTrimsEntries(t *testing.T) {
	t.Setenv("OAUTH_SCOPES", " openid,profile ,email ")

	cfg := &Config{}
	if err := applyEnvOverrides(cfg); err != nil {
		t.Fatal(err)
	}

	if len(cfg.OAuth.Scopes) != 3 || cfg.OAuth.Scopes[0] != "openid" || cfg.OAuth.Scopes[1] != "profile" || cfg.OAuth.Scopes[2] != "email" {
		t.Fatalf("scopes = %v", cfg.OAuth.Scopes)
	}
}

func TestApplyOAuthScopesEnvRejectsBlank(t *testing.T) {
	t.Setenv("OAUTH_SCOPES", "openid, ,profile")

	cfg := &Config{}
	err := applyEnvOverrides(cfg)
	if err == nil || !strings.Contains(err.Error(), "oauth.scopes contains a blank entry") {
		t.Fatalf("error = %v", err)
	}
}

func TestValidateOAuth_RequiresProviderFields(t *testing.T) {
	base := PrivXAuthConfig{
		PrivXBaseURL: "https://privx.example.com",
		RSAKeyFile:   "/path/to/key",
		RSAKeyID:     "key-1",
	}

	cfg := &Config{
		PrivXAuth: base,
	}

	err := validate(cfg)
	if err == nil {
		t.Fatal("expected validation error when oauth provider fields are missing")
	}

	cfg.Server.PublicURL = "http://localhost:8181"
	cfg.Permissions.SourceType = "AD"
	cfg.PrivXAuth.SubjectFormat = "plain"
	cfg.Server.HealthURI = "/healthz"
	cfg.OAuth = OAuthConfig{
		IssuerURL:           "https://login.example.com",
		ExpectedAudience:    "mcp-client",
		IdentityClaimField:  "email",
		IdentityMappingRule: "as-is",
	}
	if err := validate(cfg); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}

	cfg.OAuth.IssuerURL = "http://idp.example/realms/mcp"
	if err := validate(cfg); err == nil || !strings.Contains(err.Error(), "allow_http is false") {
		t.Fatalf("non-loopback issuer error = %v", err)
	}

	cfg.OAuth.AllowHTTP = true
	if err := validate(cfg); err != nil {
		t.Fatalf("allow_http issuer error = %v", err)
	}

	cfg.OAuth.AllowHTTP = false
	cfg.OAuth.IssuerURL = "http://127.0.0.1:8080/realms/mcp"
	cfg.OAuth.JWKSURI = "http://localhost:8080/jwks"
	if err := validate(cfg); err != nil {
		t.Fatalf("loopback http error = %v", err)
	}
}

func TestApplyTLSAndRSAFileEnvOverrides(t *testing.T) {
	t.Setenv("SERVER_TLS_CERT_FILE", "/path/to/mcp-tls-cert.pem")
	t.Setenv("SERVER_TLS_KEY_FILE", "/path/to/mcp-tls-key.pem")
	t.Setenv("SERVER_DISABLE_LOCALHOST_PROTECTION", "true")
	t.Setenv("SERVER_STATELESS", "1")
	t.Setenv("PRIVX_RSA_KEY_FILE", "/path/to/private-key.pem")
	t.Setenv("PRIVX_RSA_PUBLIC_KEY_FILE", "/path/to/public-key.pem")

	cfg := &Config{}
	if err := applyEnvOverrides(cfg); err != nil {
		t.Fatal(err)
	}

	if cfg.Server.TLSCertFile != "/path/to/mcp-tls-cert.pem" {
		t.Fatalf("tls_cert_file mismatch: %q", cfg.Server.TLSCertFile)
	}
	if cfg.Server.TLSKeyFile != "/path/to/mcp-tls-key.pem" {
		t.Fatalf("tls_key_file mismatch: %q", cfg.Server.TLSKeyFile)
	}
	if !cfg.Server.DisableLocalhostProtection {
		t.Fatalf("disable_localhost_protection mismatch: %v", cfg.Server.DisableLocalhostProtection)
	}
	if !cfg.Server.Stateless {
		t.Fatalf("stateless mismatch: %v", cfg.Server.Stateless)
	}
	if cfg.PrivXAuth.RSAKeyFile != "/path/to/private-key.pem" {
		t.Fatalf("rsa_key_file mismatch: %q", cfg.PrivXAuth.RSAKeyFile)
	}
	if cfg.PrivXAuth.RSAPublicKeyFile != "/path/to/public-key.pem" {
		t.Fatalf("rsa_public_key_file mismatch: %q", cfg.PrivXAuth.RSAPublicKeyFile)
	}
}

func TestApplyPermissionsSourceTypeEnvOverrides(t *testing.T) {
	t.Setenv("PERMISSIONS_SOURCE_TYPE", "MICROSOFTGRAPH")

	cfg := &Config{}
	if err := applyEnvOverrides(cfg); err != nil {
		t.Fatal(err)
	}

	if cfg.Permissions.SourceType != "MICROSOFTGRAPH" {
		t.Fatalf("expected source_type override, got %q", cfg.Permissions.SourceType)
	}
}

func TestApplyPermissionsWhitelistEnvOverrides(t *testing.T) {
	t.Setenv("PERMISSIONS_WHITELIST", "host-, user-,test-")

	cfg := &Config{}
	if err := applyEnvOverrides(cfg); err != nil {
		t.Fatal(err)
	}

	if len(cfg.Permissions.Whitelist) != 3 {
		t.Fatalf("expected 3 patterns, got %d", len(cfg.Permissions.Whitelist))
	}
	if cfg.Permissions.Whitelist[0] != "host-" || cfg.Permissions.Whitelist[1] != "user-" || cfg.Permissions.Whitelist[2] != "test-" {
		t.Fatalf("unexpected whitelist: %v", cfg.Permissions.Whitelist)
	}
}

func TestApplyPermissionsWhitelistEnvRejectsBlank(t *testing.T) {
	t.Setenv("PERMISSIONS_WHITELIST", "host-, ,user-")

	cfg := &Config{}
	err := applyEnvOverrides(cfg)
	if err == nil || !strings.Contains(err.Error(), "permissions.whitelist contains a blank entry") {
		t.Fatalf("error = %v", err)
	}
}

func TestApplyPermissionsBlacklistEnvOverrides(t *testing.T) {
	t.Setenv("PERMISSIONS_BLACKLIST", "host-delete, user-delete-")

	cfg := &Config{}
	if err := applyEnvOverrides(cfg); err != nil {
		t.Fatal(err)
	}

	if len(cfg.Permissions.Blacklist) != 2 {
		t.Fatalf("expected 2 patterns, got %d", len(cfg.Permissions.Blacklist))
	}
	if cfg.Permissions.Blacklist[0] != "host-delete" || cfg.Permissions.Blacklist[1] != "user-delete-" {
		t.Fatalf("unexpected blacklist: %v", cfg.Permissions.Blacklist)
	}
}

func TestApplyPermissionsResponseFilterEnvOverrides(t *testing.T) {
	t.Setenv("PERMISSIONS_RESPONSE_FILTER", "sudo, sh ,chmod")

	cfg := &Config{}
	if err := applyEnvOverrides(cfg); err != nil {
		t.Fatal(err)
	}

	if len(cfg.Permissions.ResponseFilter) != 3 {
		t.Fatalf("expected 3 terms, got %d", len(cfg.Permissions.ResponseFilter))
	}
	if cfg.Permissions.ResponseFilter[0] != "sudo" || cfg.Permissions.ResponseFilter[1] != "sh" || cfg.Permissions.ResponseFilter[2] != "chmod" {
		t.Fatalf("unexpected response filter: %v", cfg.Permissions.ResponseFilter)
	}
}

func TestApplyPermissionsSessionCacheTTLEnvOverrides(t *testing.T) {
	t.Setenv("PERMISSIONS_SESSION_CACHE_TTL", "2m")

	cfg := &Config{}
	if err := applyEnvOverrides(cfg); err != nil {
		t.Fatal(err)
	}

	if cfg.Permissions.SessionCacheTTL != 2*time.Minute {
		t.Fatalf("expected session cache ttl override, got %v", cfg.Permissions.SessionCacheTTL)
	}
}

func TestApplyPermissionsRefreshCooldownEnvOverrides(t *testing.T) {
	t.Setenv("PERMISSIONS_REFRESH_COOLDOWN", "45s")

	cfg := &Config{}
	if err := applyEnvOverrides(cfg); err != nil {
		t.Fatal(err)
	}

	if cfg.Permissions.RefreshCooldown != 45*time.Second {
		t.Fatalf("expected refresh cooldown override, got %v", cfg.Permissions.RefreshCooldown)
	}
}

func TestApplyPermissionsRateLimitEnvOverrides(t *testing.T) {
	t.Setenv("PERMISSIONS_REQUEST_WINDOW_SECONDS", "90")
	t.Setenv("PERMISSIONS_MAX_REQUESTS_PER_WINDOW", "25")
	t.Setenv("PERMISSIONS_MAXED_WINDOW_WAIT_SECONDS", "12")

	cfg := &Config{}
	if err := applyEnvOverrides(cfg); err != nil {
		t.Fatal(err)
	}

	if cfg.Permissions.RequestWindowSeconds != 90 {
		t.Fatalf("expected request window seconds override, got %d", cfg.Permissions.RequestWindowSeconds)
	}
	if cfg.Permissions.MaxRequestsPerWindow != 25 {
		t.Fatalf("expected max requests per window override, got %d", cfg.Permissions.MaxRequestsPerWindow)
	}
	if cfg.Permissions.MaxedWindowWaitSeconds != 12 {
		t.Fatalf("expected maxed window wait seconds override, got %d", cfg.Permissions.MaxedWindowWaitSeconds)
	}
}

func TestApplyEnvOverridesRejectsInvalidDurationAndInt(t *testing.T) {
	t.Run("session cache ttl", func(t *testing.T) {
		t.Setenv("PERMISSIONS_SESSION_CACHE_TTL", "soon")

		err := applyEnvOverrides(&Config{})
		if err == nil || !strings.Contains(err.Error(), "permissions.session_cache_ttl") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("refresh cooldown", func(t *testing.T) {
		t.Setenv("PERMISSIONS_REFRESH_COOLDOWN", "soon")

		err := applyEnvOverrides(&Config{})
		if err == nil || !strings.Contains(err.Error(), "permissions.refresh_cooldown") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("jwks cache ttl", func(t *testing.T) {
		t.Setenv("OAUTH_JWKS_CACHE_TTL", "soon")

		err := applyEnvOverrides(&Config{})
		if err == nil || !strings.Contains(err.Error(), "oauth.jwks_cache_ttl") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("request window", func(t *testing.T) {
		t.Setenv("PERMISSIONS_REQUEST_WINDOW_SECONDS", "ninety")

		err := applyEnvOverrides(&Config{})
		if err == nil || !strings.Contains(err.Error(), "PERMISSIONS_REQUEST_WINDOW_SECONDS") {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestApplyPermissionsDefaultReadOnlyEnv(t *testing.T) {
	// Same answers as permissions.default_read_only = true in the config file.
	for _, value := range []string{"true", "TRUE", " yes ", "Yes", "on", "1"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("PERMISSIONS_DEFAULT_READ_ONLY", value)

			cfg := &Config{}
			if err := applyEnvOverrides(cfg); err != nil {
				t.Fatal(err)
			}
			if !cfg.Permissions.DefaultReadOnly {
				t.Fatalf("%q left read-only off", value)
			}
		})
	}

	// Same answers as permissions.default_read_only = false.
	for _, value := range []string{"false", "no", "off", "0"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("PERMISSIONS_DEFAULT_READ_ONLY", value)

			cfg := &Config{Permissions: PermissionsConfig{DefaultReadOnly: true}}
			if err := applyEnvOverrides(cfg); err != nil {
				t.Fatal(err)
			}
			if cfg.Permissions.DefaultReadOnly {
				t.Fatalf("%q left read-only on", value)
			}
		})
	}

	t.Run("invalid", func(t *testing.T) {
		t.Setenv("PERMISSIONS_DEFAULT_READ_ONLY", "maybe")

		cfg := &Config{Permissions: PermissionsConfig{DefaultReadOnly: true}}
		err := applyEnvOverrides(cfg)
		if err == nil {
			t.Fatal("expected error")
		}
		if !cfg.Permissions.DefaultReadOnly {
			t.Fatal("invalid value turned read-only off")
		}
	})
}
