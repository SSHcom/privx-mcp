package transport

import (
	"context"
	"fmt"
	"net/http"

	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"

	"github.com/pmsshintegration/privx-mcp/internal/auth/oauth"
	spiffeauth "github.com/pmsshintegration/privx-mcp/internal/auth/spiffe"
	"github.com/pmsshintegration/privx-mcp/internal/service/logging"
)

// PeerAuthenticator identifies a caller by its TLS client certificate.
type PeerAuthenticator interface {
	Authenticate(r *http.Request) (*oauth.IdentityClaims, error)
}

// peerAuthPlaceholder is the bearer value the middleware itself puts on every request. It carries no information: the
// verifier ignores it and reads the client certificate from the request.
const peerAuthPlaceholder = "Bearer tls-client-certificate"

// WithPeerAuthentication authenticates every request by its TLS client certificate.
//
// The runtime reads the caller's claims from the MCP SDK's TokenInfo, and only the SDK's RequireBearerToken middleware
// can set that. So this middleware replaces any Authorization header from the client with a fixed placeholder, and runs
// RequireBearerToken with a verifier that ignores the token and calls the PeerAuthenticator. The TokenInfo UserID is the
// caller's SPIFFE ID, so the SDK ties each MCP session to the caller that started it. A client cannot authenticate
// with a header: whatever it sends in Authorization is discarded.
func WithPeerAuthentication(authenticator PeerAuthenticator, next http.Handler) http.Handler {
	require := mcpauth.RequireBearerToken(peerTokenVerifier(authenticator), nil)

	inner := require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if info := mcpauth.TokenInfoFromContext(r.Context()); info != nil {
			if claims := oauth.ClaimsFromTokenExtra(info.Extra); claims != nil {
				r = r.WithContext(oauth.ContextWithClaims(r.Context(), claims))
			}
		}

		next.ServeHTTP(w, r)
	}))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.Clone(r.Context())
		r.Header.Set("Authorization", peerAuthPlaceholder)

		inner.ServeHTTP(w, r)
	})
}

func peerTokenVerifier(authenticator PeerAuthenticator) mcpauth.TokenVerifier {
	return func(_ context.Context, _ string, r *http.Request) (*mcpauth.TokenInfo, error) {
		claims, err := authenticator.Authenticate(r)
		if err != nil {
			logging.Warn("client certificate authentication failed", "remote_addr", r.RemoteAddr, "err", err)

			// The detail is logged, not returned: the response body names no configuration.
			return nil, fmt.Errorf("%w: client certificate not accepted", mcpauth.ErrInvalidToken)
		}

		if claims == nil || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			return nil, fmt.Errorf("%w: client certificate not accepted", mcpauth.ErrInvalidToken)
		}

		caller, _ := claims.RawClaims[spiffeauth.RawClaimSPIFFEID].(string)
		if caller == "" {
			return nil, fmt.Errorf("%w: client certificate not accepted", mcpauth.ErrInvalidToken)
		}

		return &mcpauth.TokenInfo{
			UserID: caller,
			// The client certificate's expiry bounds this request's authentication.
			Expiration: r.TLS.PeerCertificates[0].NotAfter,
			Extra:      oauth.IdentityClaimsExtra(claims),
		}, nil
	}
}
