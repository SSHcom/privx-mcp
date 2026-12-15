package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadWithHealthURI(t *testing.T, healthLine string) (*Config, error) {
	t.Helper()

	content := `
[server]
public_url = "http://localhost:8181"
` + healthLine + `

[privx_auth]
privx_base_url = "https://privx.example.com"
rsa_key_file = "` + writeKeyFile(t) + `"
rsa_key_id = "key-1"

[permissions]
source_type = "AD"

[oauth]
issuer_url = "https://idp.example.com"
audience = "test-client"
`
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	return LoadConfig(path)
}

func TestLoadConfig_HealthURIFromTOML(t *testing.T) {
	cfg, err := loadWithHealthURI(t, `health_uri = "/internal/live"`)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	if cfg.Server.HealthURI != "/internal/live" {
		t.Fatalf("HealthURI = %q, want /internal/live", cfg.Server.HealthURI)
	}
}

func TestLoadConfig_HealthURIEnvReplacesFile(t *testing.T) {
	t.Setenv("SERVER_HEALTH_URI", "/livez")

	cfg, err := loadWithHealthURI(t, `health_uri = "/internal/live"`)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	if cfg.Server.HealthURI != "/livez" {
		t.Fatalf("HealthURI = %q, want /livez", cfg.Server.HealthURI)
	}
}

func TestLoadConfig_HealthURIRejected(t *testing.T) {
	cases := []struct {
		uri  string
		want string
	}{
		{"healthz", "must be a path"},
		{"/", "must be a path"},
		{"/healthz/", "must be a path"},
		{"/health check", "must be a path"},
		{"/healthz?x=1", "must be a path"},
		{"/{id}", "must be a path"},
		{"/mcp", "which the server serves itself"},
		{"/register", "which the server serves itself"},
		{"/.well-known/oauth-protected-resource", "which the server serves itself"},
		{"/.well-known/oauth-authorization-server", "which the server serves itself"},
	}

	for _, tc := range cases {
		t.Run(tc.uri, func(t *testing.T) {
			_, err := loadWithHealthURI(t, `health_uri = "`+tc.uri+`"`)
			if err == nil || !strings.Contains(err.Error(), "server.health_uri") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want a server.health_uri error containing %q", err, tc.want)
			}
		})
	}
}
