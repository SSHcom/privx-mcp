package bootstrap

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SSHcom/privx-sdk-go/v2/restapi"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"

	"github.com/pmsshintegration/privx-mcp/internal/config"
	"github.com/pmsshintegration/privx-mcp/internal/testutil/fakeworkloadapi"
)

const initializeBody = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`

// startSPIFFEServer runs the MCP server in spiffe mode on a real TLS listener and returns its base URL.
// extraServer is appended to the [server] section.
func startSPIFFEServer(t *testing.T, api *fakeworkloadapi.Server, extraServer string) string {
	t.Helper()

	originalConnect := connectWithAPICredentials
	connectWithAPICredentials = func(*config.Config) (restapi.Connector, error) {
		return stubConnector{}, nil
	}
	t.Cleanup(func() { connectWithAPICredentials = originalConnect })

	configPath := filepath.Join(t.TempDir(), "config.toml")
	configBody := fmt.Sprintf(`
[server]
public_url = "https://127.0.0.1:8181"
auth_mode = "spiffe"
%s

[privx_auth]
privx_base_url = "https://privx.example.com"
rsa_key_file = %q
rsa_key_id = "test-kid"

[permissions]
source_type = "LOCAL"

[spiffe]
socket_path = %q
svid_timeout_seconds = 5
username = "svc-mcp"
allowed_ids = ["spiffe://demo/mcp-proxy", "spiffe://demo/mcp-proxy-2"]
`, extraServer, writeKeyFile(t), api.SocketPath)
	if err := os.WriteFile(configPath, []byte(configBody), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	server, cleanup, err := NewServer(configPath)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(cleanup)

	if server.TLSConfig == nil {
		t.Fatal("spiffe mode must set TLS settings")
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	go func() { _ = server.ServeTLS(listener, "", "") }()

	return "https://" + listener.Addr().String()
}

// mtlsClient presents an SVID for clientID issued by issuer, and accepts only the server's SPIFFE ID.
// An empty clientID gives a client without a certificate.
func mtlsClient(t *testing.T, api, issuer *fakeworkloadapi.Server, clientID string) *http.Client {
	t.Helper()

	serverID := spiffeid.RequireFromString("spiffe://demo/mcp-server")
	bundle := api.Bundle("demo")

	tlsCfg := tlsconfig.TLSClientConfig(bundle, tlsconfig.AuthorizeID(serverID))
	if clientID != "" {
		tlsCfg = tlsconfig.MTLSClientConfig(issuer.IssueSVID(clientID), bundle, tlsconfig.AuthorizeID(serverID))
	}

	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}}
}

func postMCP(client *http.Client, url, sessionID, body string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodPost, url+"/mcp", strings.NewReader(body))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")

	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
		req.Header.Set("Mcp-Protocol-Version", "2025-06-18")
	}

	return client.Do(req)
}

func TestSPIFFE_MutualTLS(t *testing.T) {
	api := fakeworkloadapi.Start(t, "spiffe://demo/mcp-server")
	url := startSPIFFEServer(t, api, "")

	t.Run("allowed client", func(t *testing.T) {
		resp, err := postMCP(mtlsClient(t, api, api, "spiffe://demo/mcp-proxy"), url, "", initializeBody)
		if err != nil {
			t.Fatalf("initialize: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()

		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"serverInfo"`) {
			t.Fatalf("status = %d, body = %q", resp.StatusCode, body)
		}
	})

	other := fakeworkloadapi.Start(t, "spiffe://demo/other")

	refused := []struct {
		name   string
		client *http.Client
	}{
		{"ID not on the list", mtlsClient(t, api, api, "spiffe://demo/intruder")},
		{"no client certificate", mtlsClient(t, api, api, "")},
		{"allowed ID from another CA", mtlsClient(t, api, other, "spiffe://demo/mcp-proxy")},
	}

	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := postMCP(tt.client, url, "", initializeBody)
			if err == nil {
				_ = resp.Body.Close()

				t.Fatalf("got status %d, want the TLS handshake to fail", resp.StatusCode)
			}
		})
	}
}

func TestSPIFFE_SessionBoundToCaller(t *testing.T) {
	api := fakeworkloadapi.Start(t, "spiffe://demo/mcp-server")
	url := startSPIFFEServer(t, api, "stateless = false")

	resp, err := postMCP(mtlsClient(t, api, api, "spiffe://demo/mcp-proxy"), url, "", initializeBody)
	if err != nil {
		t.Fatalf("initialize: %v", err)
	}
	_ = resp.Body.Close()

	sessionID := resp.Header.Get("Mcp-Session-Id")
	if sessionID == "" {
		t.Fatalf("no session ID, status %d", resp.StatusCode)
	}

	ping := `{"jsonrpc":"2.0","id":2,"method":"ping"}`

	// The caller that started the session can use it.
	resp, err = postMCP(mtlsClient(t, api, api, "spiffe://demo/mcp-proxy"), url, sessionID, ping)
	if err != nil {
		t.Fatalf("ping: %v", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 for the caller that started the session", resp.StatusCode)
	}

	// Another allowed caller cannot.

	resp, err = postMCP(mtlsClient(t, api, api, "spiffe://demo/mcp-proxy-2"), url, sessionID, ping)
	if err != nil {
		t.Fatalf("ping: %v", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for a session started by another SPIFFE ID", resp.StatusCode)
	}
}
