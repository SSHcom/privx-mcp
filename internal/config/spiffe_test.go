package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// loadSPIFFE loads a spiffe-mode config. extraServer and extra are appended to the [server] section and to the end of the file.
func loadSPIFFE(t *testing.T, extraServer, extra string) (*Config, error) {
	t.Helper()

	body := fmt.Sprintf(`
[server]
public_url = "https://127.0.0.1:8181"
auth_mode = "spiffe"
%s

[privx_auth]
privx_base_url = "https://privx.example.com"
rsa_key_file = %q
rsa_key_id = "kid"

[permissions]
source_type = "LOCAL"
%s
`, extraServer, writeKeyFile(t), extra)

	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	return LoadConfig(path)
}

func TestLoadConfig_SPIFFE(t *testing.T) {
	cfg, err := loadSPIFFE(t, "", `
[spiffe]
socket_path = "/run/spire-agent-server/api.sock"
svid_timeout_seconds = 12
username = " svc-mcp "
allowed_ids = [" spiffe://demo/mcp-proxy ", "spiffe://demo/mcp-proxy-2"]
`)
	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}

	if cfg.Server.AuthMode != "spiffe" {
		t.Errorf("AuthMode = %q", cfg.Server.AuthMode)
	}

	if cfg.SPIFFE.SocketPath != "/run/spire-agent-server/api.sock" {
		t.Errorf("SocketPath = %q", cfg.SPIFFE.SocketPath)
	}

	if cfg.SPIFFE.SVIDTimeout != 12*time.Second {
		t.Errorf("SVIDTimeout = %s", cfg.SPIFFE.SVIDTimeout)
	}

	if cfg.SPIFFE.Username != "svc-mcp" {
		t.Errorf("Username = %q, want svc-mcp", cfg.SPIFFE.Username)
	}

	if got := fmt.Sprint(cfg.SPIFFE.AllowedIDs); got != "[spiffe://demo/mcp-proxy spiffe://demo/mcp-proxy-2]" {
		t.Errorf("AllowedIDs = %s", got)
	}
}

func TestLoadConfig_SPIFFEDefaultTimeout(t *testing.T) {
	cfg, err := loadSPIFFE(t, "", `
[spiffe]
socket_path = "/run/spire-agent-server/api.sock"
username = "svc-mcp"
allowed_ids = ["spiffe://demo/mcp-proxy"]
`)
	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}

	if cfg.SPIFFE.SVIDTimeout != 30*time.Second {
		t.Errorf("SVIDTimeout = %s, want 30s", cfg.SPIFFE.SVIDTimeout)
	}
}

func TestLoadConfig_SPIFFEEnvOverride(t *testing.T) {
	t.Setenv("SPIFFE_SOCKET_PATH", "/run/other/api.sock")
	t.Setenv("SPIFFE_SVID_TIMEOUT_SECONDS", "5")
	t.Setenv("SPIFFE_USERNAME", "svc-other")
	t.Setenv("SPIFFE_ALLOWED_IDS", "spiffe://demo/a, spiffe://demo/b")

	cfg, err := loadSPIFFE(t, "", `
[spiffe]
socket_path = "/run/spire-agent-server/api.sock"
username = "svc-mcp"
allowed_ids = ["spiffe://demo/mcp-proxy"]
`)
	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}

	if cfg.SPIFFE.SocketPath != "/run/other/api.sock" || cfg.SPIFFE.SVIDTimeout != 5*time.Second || cfg.SPIFFE.Username != "svc-other" ||
		fmt.Sprint(cfg.SPIFFE.AllowedIDs) != "[spiffe://demo/a spiffe://demo/b]" {
		t.Errorf("SPIFFE = %+v", cfg.SPIFFE)
	}
}

func TestLoadConfig_SPIFFERejected(t *testing.T) {
	tests := []struct {
		name        string
		extraServer string
		extra       string
		want        string
	}{
		{"missing socket", "", "", "spiffe.socket_path is required"},
		{"relative socket", "", "[spiffe]\nsocket_path = \"api.sock\"", "must be an absolute path"},
		{"zero timeout", "", "[spiffe]\nsocket_path = \"/run/api.sock\"\nsvid_timeout_seconds = 0", "spiffe.svid_timeout_seconds must be positive"},
		{"missing username", "", "[spiffe]\nsocket_path = \"/run/api.sock\"", "spiffe.username is required when server.auth_mode is spiffe"},
		{"blank username", "", "[spiffe]\nsocket_path = \"/run/api.sock\"\nusername = \"  \"", "spiffe.username is required when server.auth_mode is spiffe"},
		{"missing allowed_ids", "", "[spiffe]\nsocket_path = \"/run/api.sock\"\nusername = \"svc-mcp\"", "spiffe.allowed_ids must list at least one client SPIFFE ID"},
		{"empty allowed_ids", "", "[spiffe]\nsocket_path = \"/run/api.sock\"\nusername = \"svc-mcp\"\nallowed_ids = []", "spiffe.allowed_ids must list at least one client SPIFFE ID"},
		{"invalid allowed ID", "", "[spiffe]\nsocket_path = \"/run/api.sock\"\nusername = \"svc-mcp\"\nallowed_ids = [\"mcp-proxy\"]", "spiffe.allowed_ids: \"mcp-proxy\" is not a SPIFFE ID"},
		{"bare trust domain", "", "[spiffe]\nsocket_path = \"/run/api.sock\"\nusername = \"svc-mcp\"\nallowed_ids = [\"spiffe://demo\"]", "has no path"},
		{"duplicate allowed ID", "", "[spiffe]\nsocket_path = \"/run/api.sock\"\nusername = \"svc-mcp\"\nallowed_ids = [\"spiffe://demo/a\", \"spiffe://demo/a\"]", "listed more than once"},
		{"blank allowed ID", "", "[spiffe]\nsocket_path = \"/run/api.sock\"\nusername = \"svc-mcp\"\nallowed_ids = [\" \"]", "spiffe.allowed_ids contains a blank entry"},
		{"oauth settings", "", "[oauth]\nissuer_url = \"https://idp.example.com\"\n[spiffe]\nsocket_path = \"/run/api.sock\"\nusername = \"svc-mcp\"\nallowed_ids = [\"spiffe://demo/mcp-proxy\"]", "oauth.issuer_url must be empty when server.auth_mode is spiffe"},
		{"m2m mapper", "m2m_identity_mapper = \"svc " + strings.Repeat("a", 32) + "\"", "[spiffe]\nsocket_path = \"/run/api.sock\"\nusername = \"svc-mcp\"\nallowed_ids = [\"spiffe://demo/mcp-proxy\"]", "server.m2m_identity_mapper must be empty"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadSPIFFE(t, tt.extraServer, tt.extra)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("LoadConfig() error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestLoadConfig_SPIFFESettingsRequireSPIFFEMode(t *testing.T) {
	tests := []struct {
		name   string
		spiffe string
		want   string
	}{
		{"socket path", `socket_path = "/run/api.sock"`, "spiffe.socket_path must be empty unless server.auth_mode is spiffe"},
		{"username", `username = "svc-mcp"`, "spiffe.username must be empty unless server.auth_mode is spiffe"},
		{"allowed IDs", `allowed_ids = ["spiffe://demo/mcp-proxy"]`, "spiffe.allowed_ids must be empty unless server.auth_mode is spiffe"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := fmt.Sprintf(`
[server]
public_url = "https://127.0.0.1:8181"
auth_mode = "m2m"
m2m_identity_mapper = "svc %s"

[privx_auth]
privx_base_url = "https://privx.example.com"
rsa_key_file = %q
rsa_key_id = "kid"

[permissions]
source_type = "LOCAL"

[spiffe]
%s
`, strings.Repeat("a", 32), writeKeyFile(t), tt.spiffe)

			path := filepath.Join(t.TempDir(), "config.toml")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}

			_, err := LoadConfig(path)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("LoadConfig() error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestLoadConfig_SPIFFEServerSettingsRejected(t *testing.T) {
	keyFile := writeKeyFile(t)

	tests := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"http public_url", map[string]string{"SERVER_PUBLIC_URL": "http://127.0.0.1:8181"}, "server.public_url must use https when server.auth_mode is spiffe"},
		{"tls files", map[string]string{"SERVER_TLS_CERT_FILE": keyFile, "SERVER_TLS_KEY_FILE": keyFile}, "server.tls_cert_file and server.tls_key_file must be empty when server.auth_mode is spiffe"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for k, v := range tt.env {
				t.Setenv(k, v)
			}

			_, err := loadSPIFFE(t, "", `
[spiffe]
socket_path = "/run/api.sock"
username = "svc-mcp"
allowed_ids = ["spiffe://demo/mcp-proxy"]
`)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("LoadConfig() error = %v, want %q", err, tt.want)
			}
		})
	}
}
