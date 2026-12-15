package transport

import (
	"fmt"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/pmsshintegration/privx-mcp/internal/mcp/runtime"
)

// Stream serves MCP over streamable HTTP transport.
type Stream struct {
	handler http.Handler
}

// StreamConfig configures transport-level behaviour for the streamable MCP
// endpoint.
type StreamConfig struct {
	// ResourceMetadataURL is the RFC 9728 protected-resource metadata URL advertised in 401 challenges, e.g.
	// "https://mcp.example.com/.well-known/oauth-protected-resource". Set it only when the server serves that
	// document (auth_mode oauth); when empty the challenge is a plain "Bearer" without resource_metadata.
	ResourceMetadataURL string

	// Verifier validates bearer tokens at the HTTP edge: every request to /mcp is verified here; on any failure
	// (missing, expired, bad signature, wrong aud/iss) the handler responds 401 with a WWW-Authenticate challenge.
	// On success the verified claims are injected into the request context for the runtime to consume.
	Verifier BearerVerifier

	// DisableLocalhostProtection maps to
	// mcp.StreamableHTTPOptions.DisableLocalhostProtection.
	DisableLocalhostProtection bool

	// Stateless maps to mcp.StreamableHTTPOptions.Stateless.
	Stateless bool

	// PeerAuthenticator identifies callers by their TLS client certificate (auth_mode spiffe). Exactly one of
	// Verifier and PeerAuthenticator is set.
	PeerAuthenticator PeerAuthenticator

	// CheckAPIKey gates /mcp on X-API-KEY before bearer verification.
	// APIKeySum is the SHA-256 of the configured key.
	CheckAPIKey bool
	APIKeySum   [32]byte
}

// NewStream builds a streamable MCP transport endpoint handler.
//
// cfg.DisableLocalhostProtection turns off the SDK's automatic DNS-rebinding
// (Host-header) check. That protection assumes a loopback-only dev server and
// rejects any request whose Host header is not a loopback name with 403. When
// the server is deployed behind a public hostname (and typically a
// TLS-terminating proxy), it legitimately binds locally while serving a
// non-loopback Host (e.g. kk-mcp.example:8181); leaving the check on rejects
// every real client with "403 Forbidden: invalid Host header". Enable it in
// those deployments; Host trust is then enforced at the edge (TLS/proxy).
func NewStream(core *runtime.Core, cfg StreamConfig) *Stream {
	opts := &mcp.StreamableHTTPOptions{
		DisableLocalhostProtection: cfg.DisableLocalhostProtection,
		Stateless:                  cfg.Stateless,
	}

	streamable := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server {
			return core.Server()
		},
		opts,
	)

	return &Stream{handler: streamable}
}

// Handler returns the streamable MCP HTTP handler.
func (s *Stream) Handler() http.Handler {
	return s.handler
}

// RegisterRoutes mounts streamable MCP transport routes to shared mux.
// /mcp is always authenticated: by TLS client certificate when cfg.PeerAuthenticator is set, otherwise by bearer
// verification at the edge, which rejects any verification failure (expired, bad signature, wrong audience, etc.)
// with 401. The challenge names cfg.ResourceMetadataURL when it is set.
func RegisterRoutes(mux *http.ServeMux, core *runtime.Core, cfg StreamConfig) error {
	if mux == nil {
		return fmt.Errorf("mcp mux is required")
	}

	if core == nil {
		return fmt.Errorf("mcp runtime core is required")
	}

	if (cfg.Verifier == nil) == (cfg.PeerAuthenticator == nil) {
		return fmt.Errorf("exactly one of bearer verifier and peer authenticator is required")
	}

	handler := NewStream(core, cfg).Handler()

	if cfg.PeerAuthenticator != nil {
		handler = WithPeerAuthentication(cfg.PeerAuthenticator, handler)
	} else {
		handler = WithBearerVerification(cfg.ResourceMetadataURL, cfg.Verifier, handler)
		if cfg.CheckAPIKey {
			handler = WithAPIKey(cfg.APIKeySum, handler)
		}
	}

	handler = withRequestLogging(handler, core.LogToolBody)
	mux.Handle("/mcp", handler)

	return nil
}
