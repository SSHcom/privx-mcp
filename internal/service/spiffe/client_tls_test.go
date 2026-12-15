package spiffe

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"

	"github.com/pmsshintegration/privx-mcp/internal/testutil/fakeworkloadapi"
)

const (
	testProxyID  = "spiffe://demo/mcp-proxy"
	testServerID = "spiffe://demo/mcp-server"
)

// peerRecorder is an mTLS test server that records the serial of each client certificate it sees.
type peerRecorder struct {
	mu      sync.Mutex
	serials []string
}

func (p *peerRecorder) last() string {
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.serials) == 0 {
		return ""
	}

	return p.serials[len(p.serials)-1]
}

// startMTLSServer serves HTTPS with an SVID for serverID from issuer, and requires a client SVID that chains to api's CA.
func startMTLSServer(t *testing.T, api, issuer *fakeworkloadapi.Server, serverID string) (string, *peerRecorder) {
	t.Helper()

	rec := &peerRecorder{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.serials = append(rec.serials, r.TLS.PeerCertificates[0].SerialNumber.String())
		rec.mu.Unlock()

		w.WriteHeader(http.StatusNoContent)
	}))
	// Not StartTLS: it adds its own certificate, which the server would present instead of the SVID.
	tlsCfg := tlsconfig.MTLSServerConfig(issuer.IssueSVID(serverID), api.Bundle("demo"), tlsconfig.AuthorizeAny())
	srv.Listener = tls.NewListener(srv.Listener, tlsCfg)
	srv.Start()
	t.Cleanup(srv.Close)

	return "https://" + srv.Listener.Addr().String(), rec
}

func newTestSource(t *testing.T, api *fakeworkloadapi.Server) *Source {
	t.Helper()

	source, err := NewSource(context.Background(), Config{SocketPath: api.SocketPath, SVIDTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("NewSource() error = %v", err)
	}

	t.Cleanup(func() { _ = source.Close() })

	return source
}

func clientFor(source *Source, serverID string) *http.Client {
	tlsCfg := source.ClientTLSConfig(spiffeid.RequireFromString(serverID))

	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}}
}

func TestClientTLSConfig(t *testing.T) {
	api := fakeworkloadapi.Start(t, testProxyID)
	otherCA := fakeworkloadapi.Start(t, testProxyID)
	source := newTestSource(t, api)

	tests := []struct {
		name     string
		issuer   *fakeworkloadapi.Server
		serverID string
		wantErr  string
	}{
		{"expected server ID", api, testServerID, ""},
		{"other ID in the trust domain", api, "spiffe://demo/other", `unexpected ID "spiffe://demo/other"`},
		{"server certificate from another CA", otherCA, testServerID, "x509svid: could not verify leaf certificate"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			url, rec := startMTLSServer(t, api, tt.issuer, tt.serverID)

			resp, err := clientFor(source, testServerID).Get(url)
			if tt.wantErr != "" {
				if err == nil {
					_ = resp.Body.Close()
					t.Fatalf("Get() succeeded, want error containing %q", tt.wantErr)
				}

				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Get() error = %v, want %q", err, tt.wantErr)
				}

				if rec.last() != "" {
					t.Fatal("the server handled a request after a refused handshake")
				}

				return
			}

			if err != nil {
				t.Fatalf("Get() error = %v", err)
			}

			_ = resp.Body.Close()

			if rec.last() == "" {
				t.Fatal("the server saw no client certificate")
			}
		})
	}
}

func TestClientTLSConfigMinVersion(t *testing.T) {
	api := fakeworkloadapi.Start(t, testProxyID)
	source := newTestSource(t, api)

	if got := source.ClientTLSConfig(spiffeid.RequireFromString(testServerID)).MinVersion; got != tls.VersionTLS12 {
		t.Fatalf("MinVersion = %x, want TLS 1.2", got)
	}
}

// A new connection after rotation presents the new SVID, without a new Source or TLS config.
func TestClientTLSConfigFollowsRotation(t *testing.T) {
	api := fakeworkloadapi.Start(t, testProxyID)
	source := newTestSource(t, api)
	url, rec := startMTLSServer(t, api, api, testServerID)
	client := clientFor(source, testServerID)

	get := func() string {
		t.Helper()

		resp, err := client.Get(url)
		if err != nil {
			t.Fatalf("Get() error = %v", err)
		}

		_ = resp.Body.Close()
		client.CloseIdleConnections()

		return rec.last()
	}

	before := get()

	api.Rotate()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if get() != before {
			return
		}

		time.Sleep(10 * time.Millisecond)
	}

	t.Fatal("the client kept presenting the SVID from before rotation")
}
