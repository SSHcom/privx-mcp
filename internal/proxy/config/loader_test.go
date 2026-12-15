package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoad_RequiresPath(t *testing.T) {
	_, err := Load("")
	if err == nil {
		t.Fatal("Load() error = nil, want required path")
	}
}

func TestLoad_FromTOML(t *testing.T) {
	path := writeTOML(t, `
mcp_url = "https://mcp.example.example/mcp"
allow_http = true
log_level = "debug"

[callback]
host = "localhost"
port = 4444
path = "/oauth/callback"
auth_timeout_seconds = 30

[client]
client_id = "proxy"
client_secret = "s3cret"
scopes = ["mcp"]
token_endpoint_auth_method = "client_secret_post"
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.MCPURL != "https://mcp.example.example/mcp" {
		t.Errorf("MCPURL = %q", cfg.MCPURL)
	}

	if !cfg.AllowHTTP {
		t.Error("AllowHTTP = false, want true")
	}

	if cfg.LogLevel != "debug" {
		t.Errorf("LogLevel = %q", cfg.LogLevel)
	}

	if cfg.Callback.Port != 4444 {
		t.Errorf("Callback.Port = %d", cfg.Callback.Port)
	}

	if cfg.Client.ClientID != "proxy" {
		t.Errorf("Client.ClientID = %q", cfg.Client.ClientID)
	}
}

func TestLoad_RejectsMissingMCPURL(t *testing.T) {
	path := writeTOML(t, `allow_http = true`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load() error = nil, want missing mcp_url")
	}
}

func TestLoad_RejectsNonLoopbackHTTPWithoutAllow(t *testing.T) {
	path := writeTOML(t, `mcp_url = "http://example.com/mcp"`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load() error = nil, want http without allow_http")
	}
}

func TestLoad_AllowsLoopbackHTTPWithoutAllow(t *testing.T) {
	path := writeTOML(t, `mcp_url = "http://localhost:8181/mcp"`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.AllowHTTP {
		t.Error("AllowHTTP = true, want default false")
	}
}

func TestLoad_MissingFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "missing.toml"))
	if err == nil {
		t.Fatal("Load() error = nil, want missing file")
	}
}

func TestLoad_ConfidentialClientRequiresAuthMethod(t *testing.T) {
	path := writeTOML(t, `
mcp_url = "https://mcp.example.example/mcp"

[client]
client_id = "proxy"
client_secret = "s3cret"
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load() error = nil, want token_endpoint_auth_method")
	}
}

func TestLoad_RejectsCallbackPathWithoutSlash(t *testing.T) {
	path := writeTOML(t, `
mcp_url = "https://mcp.example.example/mcp"

[callback]
path = "oauth/callback"
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load() error = nil, want callback.path")
	}
}

func writeTOML(t *testing.T, body string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "privx-mcp-proxy.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func TestLoad_SPIFFE(t *testing.T) {
	path := writeTOML(t, `
mcp_url = "https://mcp.example.example/mcp"
auth_mode = "spiffe"

[spiffe]
socket_path = "/run/spire-agent-client/api.sock"
server_id = "spiffe://demo/mcp-server"
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.AuthMode != "spiffe" {
		t.Errorf("AuthMode = %q", cfg.AuthMode)
	}

	if cfg.SPIFFE.SocketPath != "/run/spire-agent-client/api.sock" || cfg.SPIFFE.SVIDTimeout != 30*time.Second {
		t.Errorf("SPIFFE = %+v", cfg.SPIFFE)
	}

	if got := cfg.SPIFFEServerID.String(); got != "spiffe://demo/mcp-server" {
		t.Errorf("SPIFFEServerID = %q", got)
	}
}

func TestLoad_AuthModeDefaultsToOAuth(t *testing.T) {
	path := writeTOML(t, `mcp_url = "https://mcp.example.example/mcp"`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.AuthMode != "oauth" {
		t.Errorf("AuthMode = %q, want oauth", cfg.AuthMode)
	}
}

func TestLoad_AuthModeRejected(t *testing.T) {
	const spiffeSection = "\n[spiffe]\nsocket_path = \"/run/api.sock\"\nserver_id = \"spiffe://demo/mcp-server\"\n"
	const noServerID = "\n[spiffe]\nsocket_path = \"/run/api.sock\"\n"

	tests := []struct {
		name string
		body string
		want string
	}{
		{"unknown mode", `mcp_url = "https://mcp.example.example/mcp"` + "\nauth_mode = \"m2m\"", "auth_mode must be oauth or spiffe"},
		{"spiffe section in oauth", `mcp_url = "https://mcp.example.example/mcp"` + spiffeSection, "[spiffe] must be absent when auth_mode is oauth"},
		{"spiffe without section", `mcp_url = "https://mcp.example.example/mcp"` + "\nauth_mode = \"spiffe\"", "spiffe.socket_path is required"},
		{"spiffe zero timeout", `mcp_url = "https://mcp.example.example/mcp"` + "\nauth_mode = \"spiffe\"" + spiffeSection + "svid_timeout_seconds = 0", "spiffe.svid_timeout_seconds must be positive"},
		{"spiffe with client", `mcp_url = "https://mcp.example.example/mcp"` + "\nauth_mode = \"spiffe\"\n[client]\nclient_id = \"proxy\"" + spiffeSection, "[callback] and [client] must be absent"},
		{"spiffe with callback", `mcp_url = "https://mcp.example.example/mcp"` + "\nauth_mode = \"spiffe\"\n[callback]\nport = 4444" + spiffeSection, "[callback] and [client] must be absent"},
		{"spiffe without server_id", `mcp_url = "https://mcp.example.example/mcp"` + "\nauth_mode = \"spiffe\"" + noServerID, "spiffe.server_id is required"},
		{"server_id not a SPIFFE ID", `mcp_url = "https://mcp.example.example/mcp"` + "\nauth_mode = \"spiffe\"" + noServerID + "server_id = \"mcp-server\"", "spiffe.server_id: \"mcp-server\" is not a SPIFFE ID"},
		{"server_id bare trust domain", `mcp_url = "https://mcp.example.example/mcp"` + "\nauth_mode = \"spiffe\"" + noServerID + "server_id = \"spiffe://demo\"", "has no path"},
		{"spiffe over http", `mcp_url = "http://localhost:8181/mcp"` + "\nauth_mode = \"spiffe\"" + spiffeSection, "mcp_url must use https"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(writeTOML(t, tt.body))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Load() error = %v, want %q", err, tt.want)
			}
		})
	}
}
