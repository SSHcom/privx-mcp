package bootstrap

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/SSHcom/privx-sdk-go/v2/restapi"

	"github.com/pmsshintegration/privx-mcp/internal/auth"
	"github.com/pmsshintegration/privx-mcp/internal/auth/m2m"
	"github.com/pmsshintegration/privx-mcp/internal/auth/oauth"
	"github.com/pmsshintegration/privx-mcp/internal/auth/oauth/wellknown"
	"github.com/pmsshintegration/privx-mcp/internal/auth/privx"
	spiffeauth "github.com/pmsshintegration/privx-mcp/internal/auth/spiffe"
	"github.com/pmsshintegration/privx-mcp/internal/config"
	"github.com/pmsshintegration/privx-mcp/internal/mcp/registry"
	"github.com/pmsshintegration/privx-mcp/internal/mcp/runtime"
	"github.com/pmsshintegration/privx-mcp/internal/mcp/transport"
	httpservice "github.com/pmsshintegration/privx-mcp/internal/service/http"
	"github.com/pmsshintegration/privx-mcp/internal/service/logging"
	"github.com/pmsshintegration/privx-mcp/internal/service/security"
	"github.com/pmsshintegration/privx-mcp/internal/service/session"
	"github.com/pmsshintegration/privx-mcp/internal/service/spiffe"
	"github.com/pmsshintegration/privx-mcp/internal/tools"
)

var connectWithAPICredentials = privx.ConnectWithAPICredentials

// NewServer builds the shared HTTP server and returns a shutdown cleanup function.
func NewServer(configPath string) (*http.Server, func(), error) {
	// Load the configuration
	cfg, err := config.LoadConfig(configPath)
	if err != nil {
		return nil, nil, err
	}

	return NewServerFromConfig(cfg)
}

// NewServerFromConfig builds the shared HTTP server from an already-loaded
// configuration and returns a shutdown cleanup function.
func NewServerFromConfig(cfg *config.Config) (*http.Server, func(), error) {
	return newServer(cfg, connectWithAPICredentials)
}

// NewServerWithPermissionsConnector is NewServerFromConfig with a given PrivX connector for permission lookups, in place
// of one signed in with the API client credentials in privx_auth. Tests use it to run the whole server without PrivX.
func NewServerWithPermissionsConnector(cfg *config.Config, connector restapi.Connector) (*http.Server, func(), error) {
	return newServer(cfg, func(*config.Config) (restapi.Connector, error) { return connector, nil })
}

func newServer(cfg *config.Config, connectPermissions func(*config.Config) (restapi.Connector, error)) (*http.Server, func(), error) {
	if cfg == nil {
		return nil, nil, fmt.Errorf("config is required")
	}

	// closers run in reverse order on failure and in the returned cleanup.
	var closers []func()

	closeAll := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
	}

	// In spiffe mode the server's identity comes first: without an SVID it cannot serve, so it fails before anything else.
	var spiffeSource *spiffe.Source

	if cfg.Server.AuthMode == "spiffe" {
		source, err := startSPIFFE(cfg)
		if err != nil {
			return nil, nil, err
		}

		spiffeSource = source

		closers = append(closers, func() {
			if err := source.Close(); err != nil {
				logging.Warn("close SPIFFE source", "err", err)
			}
		})
	}

	permissionsConnector, err := connectPermissions(cfg)
	if err != nil {
		closeAll()

		return nil, nil, fmt.Errorf("initialize PrivX permission connector: %w", err)
	}

	stream := transport.StreamConfig{
		DisableLocalhostProtection: cfg.Server.DisableLocalhostProtection,
		Stateless:                  cfg.Server.Stateless,
		CheckAPIKey:                cfg.Server.M2MJWTKeySet,
		APIKeySum:                  cfg.Server.M2MJWTKey,
	}

	// /mcp is gated at the HTTP edge: by the TLS client certificate in spiffe mode, otherwise by a bearer token.
	if spiffeSource != nil {
		stream.PeerAuthenticator = spiffeauth.NewAuthenticator(cfg.SPIFFE.AllowedIDs, cfg.SPIFFE.Username)
	} else {
		verifier, err := buildIdentityVerifier(cfg)
		if err != nil {
			closeAll()

			return nil, nil, err
		}

		stream.Verifier = verifier
		closers = append(closers, verifier.Close)

		// Only oauth mode serves the protected-resource metadata, so only it names the document in 401 challenges.
		if cfg.Server.AuthMode == "oauth" {
			stream.ResourceMetadataURL = protectedResourceMetadataURL(cfg)
		}
	}

	logIdentityVerifier(cfg)
	logSensitiveDataTools(cfg)

	// Build the runtime core. Authentication happens at the edge; the
	// authenticator consumes already-verified claims from request context.
	core := buildRuntimeCore(
		cfg,
		auth.NewAuthenticator(cfg),
		transport.HTTPClaimsSource{},
		runtime.NewPermissionEngineWithClient(
			permissionsConnector,
			runtime.WithSessionService(session.NewService(cfg.Permissions.SessionCacheTTL), cfg.PrivXAuth.PrivXBaseURL),
			runtime.WithSourceType(cfg.Permissions.SourceType),
			runtime.WithRefreshCooldown(cfg.Permissions.RefreshCooldown),
		),
	)

	// The health endpoint is served in every mode. In oauth mode the server is a resource server only: /mcp verifies
	// bearer tokens at the edge, and /.well-known/oauth-protected-resource tells clients which provider to get them from.
	registrars := []httpservice.RouteRegistrar{httpservice.HealthRoute(cfg.Server.HealthURI)}
	if cfg.Server.AuthMode == "oauth" {
		registrars = append(registrars, oauthRoutes(cfg)...)
	}

	registrars = append(registrars, func(m *http.ServeMux) error {
		return transport.RegisterRoutes(m, core, stream)
	})

	mux, err := httpservice.NewMux(registrars...)
	if err != nil {
		closeAll()

		return nil, nil, err
	}

	server, closeServer, err := httpservice.NewHTTPServer(httpservice.Options{
		Addr:              cfg.Server.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ShutdownTimeout:   5 * time.Second,
	})
	if err != nil {
		closeAll()

		return nil, nil, err
	}

	closers = append(closers, closeServer)

	if spiffeSource != nil {
		useSPIFFETLS(server, spiffeSource, cfg)
	}

	return server, closeAll, nil
}

// Routes lists the HTTP paths the server serves for cfg, for the startup log.
func Routes(cfg *config.Config) []string {
	routes := []string{cfg.Server.HealthURI}

	if cfg.Server.AuthMode == "oauth" {
		routes = append(routes, wellknown.ProtectedResourceURL)
		if cfg.OAuth.DCRStubClientID != "" {
			routes = append(routes, wellknown.OAuthMetadataURL, wellknown.DCRStubURL)
		}
	}

	return append(routes, "/mcp")
}

// buildRuntimeCore constructs the transport-agnostic MCP runtime. Token
// verification is performed at the HTTP edge (see transport.WithBearerVerification);
// the authenticator only consumes already-verified claims.
func buildRuntimeCore(cfg *config.Config, authenticator auth.Authenticator, claimsSource runtime.ClaimsSource, permissionOverride ...*runtime.PermissionEngine) *runtime.Core {
	reg := registry.NewRegistry()
	tools.Register(reg, cfg)

	permissions := runtime.NewPermissionEngine()
	if len(permissionOverride) > 0 && permissionOverride[0] != nil {
		permissions = permissionOverride[0]
	}

	return runtime.NewCore(
		cfg.Server,
		authenticator,
		reg,
		permissions,
		claimsSource,
		runtime.WithResponseFilter(security.NewFilter(cfg.Permissions.ResponseFilter)),
		runtime.WithRateLimiter(
			session.NewRateLimiter(
				cfg.Permissions.RequestWindowSeconds,
				cfg.Permissions.MaxRequestsPerWindow,
				cfg.Permissions.MaxedWindowWaitSeconds,
			),
			cfg.PrivXAuth.PrivXBaseURL,
		),
	)
}

// identityVerifier is the HTTP-edge bearer check.
// OAuth uses JWKS (and introspection for opaque tokens when configured), m2m compares a secret, and m2m-jwt maps a JWT claim.
type identityVerifier interface {
	Verify(ctx context.Context, raw string) (*oauth.IdentityClaims, error)
	Close()
}

func buildIdentityVerifier(cfg *config.Config) (identityVerifier, error) {
	switch cfg.Server.AuthMode {
	case "m2m":
		return m2m.NewVerifier(cfg.Server.M2MIdentityMapper), nil
	case "m2m-jwt":
		return m2m.NewJWTVerifier(cfg.Server.M2MJWTIdentityMapper, cfg.Server.M2MJWTIssuer), nil
	}

	return buildOAuthVerifier(cfg.OAuth)
}

func logIdentityVerifier(cfg *config.Config) {
	usernames := make([]string, 0, len(cfg.Server.M2MIdentityMapper)+len(cfg.Server.M2MJWTIdentityMapper))
	for _, mapping := range cfg.Server.M2MIdentityMapper {
		usernames = append(usernames, mapping.Username)
	}

	for _, mapping := range cfg.Server.M2MJWTIdentityMapper {
		usernames = append(usernames, mapping.Username)
	}

	if cfg.Server.AuthMode == "spiffe" {
		usernames = append(usernames, cfg.SPIFFE.Username)
	}

	logging.Info(
		"identity verifier ready",
		"auth_mode", cfg.Server.AuthMode,
		"m2m_identity_mapper", len(cfg.Server.M2MIdentityMapper),
		"m2m_jwt_identity_mapper", len(cfg.Server.M2MJWTIdentityMapper),
		"usernames", usernames,
	)
}

// logSensitiveDataTools emits a startup warning when the sensitive-data tool
// gate is open, so an operator can see in the logs that tools which may expose
// secrets or raw session content are registered, and in which access mode.
func logSensitiveDataTools(cfg *config.Config) {
	if !cfg.Permissions.EnableSensitiveDataTools {
		if cfg.Permissions.SensitiveDataToolsAllowNonAdmin {
			logging.Warn(
				"permissions.sensitive_data_tools_allow_non_admin is set but has no effect " +
					"because permissions.enable_sensitive_data_tools is false",
			)
		}

		return
	}

	access := "privx-admin only"
	if cfg.Permissions.SensitiveDataToolsAllowNonAdmin {
		access = "any user with the tool's granular PrivX permissions"
	}

	logging.Warn(
		"sensitive-data tools are ENABLED; these can expose secrets and raw session content. "+
			"Enable only with a private/self-hosted LLM you control.",
		"access", access,
	)
}
