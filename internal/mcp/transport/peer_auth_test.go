package transport

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"

	"github.com/pmsshintegration/privx-mcp/internal/auth/oauth"
	spiffeauth "github.com/pmsshintegration/privx-mcp/internal/auth/spiffe"
)

type stubPeerAuthenticator struct {
	claims *oauth.IdentityClaims
	err    error
	seen   string // Authorization header the authenticator saw
}

func (s *stubPeerAuthenticator) Authenticate(r *http.Request) (*oauth.IdentityClaims, error) {
	s.seen = r.Header.Get("Authorization")

	return s.claims, s.err
}

func peerRequest(notAfter time.Time) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/mcp", http.NoBody)
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{NotAfter: notAfter}}}

	return r
}

func TestWithPeerAuthentication_PutsClaimsOnTokenInfo(t *testing.T) {
	claims := &oauth.IdentityClaims{
		Issuer:    spiffeauth.Issuer,
		Subject:   "svc-mcp",
		RawClaims: map[string]any{spiffeauth.RawClaimSPIFFEID: "spiffe://demo/mcp-proxy"},
	}
	authn := &stubPeerAuthenticator{claims: claims}
	notAfter := time.Now().Add(5 * time.Minute).Truncate(time.Second)

	var (
		gotInfo   *mcpauth.TokenInfo
		gotClaims *oauth.IdentityClaims
		gotHeader string
	)

	handler := WithPeerAuthentication(authn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotInfo = mcpauth.TokenInfoFromContext(r.Context())
		gotClaims = oauth.ClaimsFromContext(r.Context())
		gotHeader = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))

	req := peerRequest(notAfter)
	req.Header.Set("Authorization", "Bearer from-the-client")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %q", rec.Code, rec.Body.String())
	}

	if gotInfo == nil || gotInfo.UserID != "spiffe://demo/mcp-proxy" || !gotInfo.Expiration.Equal(notAfter) {
		t.Fatalf("TokenInfo = %+v", gotInfo)
	}

	if oauth.ClaimsFromTokenExtra(gotInfo.Extra) != claims || gotClaims != claims {
		t.Fatal("claims not passed on")
	}

	if authn.seen == "Bearer from-the-client" || gotHeader == "Bearer from-the-client" {
		t.Fatal("the client's Authorization header was not replaced")
	}

	if req.Header.Get("Authorization") != "Bearer from-the-client" {
		t.Fatal("the caller's request was modified")
	}
}

func TestWithPeerAuthentication_Rejects(t *testing.T) {
	tests := []struct {
		name  string
		authn *stubPeerAuthenticator
		req   *http.Request
	}{
		{
			name:  "authenticator error",
			authn: &stubPeerAuthenticator{err: errors.New(`SPIFFE ID "spiffe://demo/x" is not in spiffe.allowed_ids`)},
			req:   peerRequest(time.Now().Add(time.Minute)),
		},
		{
			name: "expired client certificate",
			authn: &stubPeerAuthenticator{claims: &oauth.IdentityClaims{
				Subject:   "svc-mcp",
				RawClaims: map[string]any{spiffeauth.RawClaimSPIFFEID: "spiffe://demo/mcp-proxy"},
			}},
			req: peerRequest(time.Now().Add(-time.Minute)),
		},
		{
			name:  "claims without SPIFFE ID",
			authn: &stubPeerAuthenticator{claims: &oauth.IdentityClaims{Subject: "svc-mcp"}},
			req:   peerRequest(time.Now().Add(time.Minute)),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := WithPeerAuthentication(tt.authn, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("next handler must not run")
			}))

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, tt.req)

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}

			if rec.Header().Get("WWW-Authenticate") != "" {
				t.Fatalf("WWW-Authenticate = %q, want none", rec.Header().Get("WWW-Authenticate"))
			}

			if strings.Contains(rec.Body.String(), "allowed_ids") {
				t.Fatalf("body names configuration: %q", rec.Body.String())
			}
		})
	}
}
