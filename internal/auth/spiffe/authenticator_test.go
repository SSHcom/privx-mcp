package spiffe

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/pmsshintegration/privx-mcp/internal/testutil/fakeworkloadapi"
)

func requestWithPeer(certs ...*x509.Certificate) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/mcp", http.NoBody)
	r.TLS = &tls.ConnectionState{PeerCertificates: certs}

	return r
}

func TestAuthenticator(t *testing.T) {
	api := fakeworkloadapi.Start(t, "spiffe://demo/mcp-server")
	allowed := spiffeid.RequireFromString("spiffe://demo/mcp-proxy")
	a := NewAuthenticator([]spiffeid.ID{allowed}, "svc-mcp")

	t.Run("allowed ID", func(t *testing.T) {
		svid := api.IssueSVID("spiffe://demo/mcp-proxy")

		claims, err := a.Authenticate(requestWithPeer(svid.Certificates...))
		if err != nil {
			t.Fatalf("Authenticate() error = %v", err)
		}

		if claims.Issuer != Issuer || claims.Subject != "svc-mcp" || claims.RawClaims[RawClaimSPIFFEID] != allowed.String() {
			t.Fatalf("claims = %+v", claims)
		}
	})

	tests := []struct {
		name string
		req  *http.Request
		want string
	}{
		{"not on the list", requestWithPeer(api.IssueSVID("spiffe://demo/other").Certificates...), "not in spiffe.allowed_ids"},
		{"same path in another trust domain", requestWithPeer(api.IssueSVID("spiffe://other/mcp-proxy").Certificates...), "not in spiffe.allowed_ids"},
		{"no SPIFFE ID", requestWithPeer(&x509.Certificate{URIs: []*url.URL{{Scheme: "https", Host: "example.com", Path: "/mcp-proxy"}}}), "no SPIFFE ID"},
		{"no client certificate", requestWithPeer(), ErrNoClientCertificate.Error()},
		{"no TLS", httptest.NewRequest(http.MethodPost, "/mcp", http.NoBody), ErrNoClientCertificate.Error()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims, err := a.Authenticate(tt.req)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Authenticate() = %+v, %v; want error %q", claims, err, tt.want)
			}
		})
	}

	if _, err := a.Authenticate(requestWithPeer()); !errors.Is(err, ErrNoClientCertificate) {
		t.Fatalf("error = %v, want ErrNoClientCertificate", err)
	}
}
