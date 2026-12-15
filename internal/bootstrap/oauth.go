package bootstrap

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/pmsshintegration/privx-mcp/internal/auth/oauth"
	"github.com/pmsshintegration/privx-mcp/internal/auth/oauth/wellknown"
	"github.com/pmsshintegration/privx-mcp/internal/config"
	httpservice "github.com/pmsshintegration/privx-mcp/internal/service/http"
	"github.com/pmsshintegration/privx-mcp/internal/service/logging"
	"github.com/pmsshintegration/privx-mcp/internal/utils"
)

// oauthRoutes returns the routes served only in oauth mode: protected-resource metadata, and the DCR stub with its
// authorization-server metadata when oauth.dcr_stub_client_id is set. Clients run the browser-based OAuth flow
// directly with the provider.
func oauthRoutes(cfg *config.Config) []httpservice.RouteRegistrar {
	mcpResource := strings.TrimRight(cfg.Server.PublicURL, "/") + "/mcp"

	return []httpservice.RouteRegistrar{
		func(m *http.ServeMux) error {
			authServer := cfg.OAuth.IssuerURL
			if cfg.OAuth.DCRStubClientID != "" {
				authServer = cfg.Server.PublicURL
			}

			return wellknown.RegisterRoutes(m, wellknown.ProtectedResourceConfig{
				Resource:             mcpResource,
				AuthorizationServers: []string{authServer},
			})
		},
		func(m *http.ServeMux) error {
			if cfg.OAuth.DCRStubClientID == "" {
				return nil
			}

			return wellknown.RegisterDCRStub(m, wellknown.DCRStubConfig{
				ClientID:     cfg.OAuth.DCRStubClientID,
				ClientSecret: cfg.OAuth.DCRStubClientSecret,
				Scopes:       cfg.OAuth.Scopes,
			})
		},
		func(m *http.ServeMux) error {
			if cfg.OAuth.DCRStubClientID == "" {
				return nil
			}

			return wellknown.RegisterOAuthMetadata(m, wellknown.OAuthMetadataConfig{
				PublicURL:         cfg.Server.PublicURL,
				UpstreamIssuerURL: cfg.OAuth.IssuerURL,
				Scopes:            cfg.OAuth.Scopes,
				AllowHTTP:         cfg.OAuth.AllowHTTP,
			})
		},
	}
}

// protectedResourceMetadataURL is the address of the RFC 9728 document that oauthRoutes serves.
func protectedResourceMetadataURL(cfg *config.Config) string {
	return strings.TrimRight(cfg.Server.PublicURL, "/") + wellknown.ProtectedResourceURL
}

// buildOAuthVerifier verifies JWTs with the provider's JWKS, and opaque tokens by introspection when an introspection client is configured.
func buildOAuthVerifier(provider config.OAuthConfig) (identityVerifier, error) {
	issuerURL, jwksURI, err := resolveVerifierEndpoints(provider.IssuerURL, provider.JWKSURI, provider.AllowHTTP)
	if err != nil {
		return nil, err
	}

	jwtVerifier, err := oauth.NewJWKSTokenVerifier(oauth.JWKSTokenVerifierConfig{
		JWKSURI:          jwksURI,
		ExpectedIssuer:   issuerURL,
		ExpectedAudience: provider.ExpectedAudience,
		CacheTTL:         provider.JWKSCacheTTL,
		AllowHTTP:        provider.AllowHTTP,
	})
	if err != nil {
		return nil, err
	}

	if provider.IntrospectionClientID == "" {
		return jwtVerifier, nil
	}

	opaqueVerifier, err := buildIntrospectionVerifier(provider, issuerURL)
	if err != nil {
		jwtVerifier.Close()

		return nil, err
	}

	return &oauth.RoutingTokenVerifier{JWT: jwtVerifier, Opaque: opaqueVerifier}, nil
}

// buildIntrospectionVerifier reads introspection_endpoint from discovery and
// fails when the provider does not advertise one.
func buildIntrospectionVerifier(provider config.OAuthConfig, issuerURL string) (*oauth.IntrospectionVerifier, error) {
	discoveryCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	doc, err := oauth.NewHTTPDiscoveryClient(nil, provider.AllowHTTP).Fetch(discoveryCtx, issuerURL)
	if err != nil {
		return nil, fmt.Errorf("fetch provider discovery document: %w", err)
	}

	if doc.IntrospectionEndpoint == "" {
		return nil, fmt.Errorf("oauth.introspection_client_id is set but the provider discovery document has no introspection_endpoint")
	}

	verifier, err := oauth.NewIntrospectionVerifier(oauth.IntrospectionVerifierConfig{
		Endpoint:         doc.IntrospectionEndpoint,
		ClientID:         provider.IntrospectionClientID,
		ClientSecret:     provider.IntrospectionClientSecret,
		ExpectedIssuer:   issuerURL,
		ExpectedAudience: provider.ExpectedAudience,
		AllowHTTP:        provider.AllowHTTP,
	})
	if err != nil {
		return nil, err
	}

	logging.Info("opaque access tokens enabled", "introspection_endpoint", doc.IntrospectionEndpoint)

	return verifier, nil
}

func resolveVerifierEndpoints(issuerURL, jwksURI string, allowHTTP bool) (string, string, error) {
	if strings.TrimSpace(issuerURL) == "" {
		return "", "", fmt.Errorf("oauth.issuer_url is required")
	}

	if _, err := utils.RequireHTTPURL(issuerURL, allowHTTP); err != nil {
		return "", "", fmt.Errorf("oauth.issuer_url: %w", err)
	}

	if jwksURI != "" {
		if _, err := utils.RequireHTTPURL(jwksURI, allowHTTP); err != nil {
			return "", "", fmt.Errorf("oauth.jwks_uri: %w", err)
		}

		return issuerURL, jwksURI, nil
	}

	discoveredJWKS, err := discoverJWKSURI(issuerURL, allowHTTP)
	if err != nil {
		return "", "", err
	}

	return issuerURL, discoveredJWKS, nil
}

func discoverJWKSURI(issuerURL string, allowHTTP bool) (string, error) {
	if strings.TrimSpace(issuerURL) == "" {
		return "", fmt.Errorf("oauth.issuer_url is required")
	}

	discoveryCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	discoveryDoc, err := oauth.NewHTTPDiscoveryClient(nil, allowHTTP).Fetch(discoveryCtx, issuerURL)
	if err != nil {
		return "", fmt.Errorf("fetch provider discovery document: %w", err)
	}

	return discoveryDoc.JWKSURI, nil
}
