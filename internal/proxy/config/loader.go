package config

import (
	"fmt"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/pmsshintegration/privx-mcp/internal/service/spiffe"
)

type tomlConfig struct {
	MCPURL    string `toml:"mcp_url"`
	AllowHTTP bool   `toml:"allow_http"`
	LogLevel  string `toml:"log_level"`
	LogFile   string `toml:"log_file"`
	AuthMode  string `toml:"auth_mode"`

	Callback struct {
		Host               string `toml:"host"`
		Port               int    `toml:"port"`
		Path               string `toml:"path"`
		AuthTimeoutSeconds int    `toml:"auth_timeout_seconds"`
	} `toml:"callback"`

	Client struct {
		ClientID                string   `toml:"client_id"`
		ClientSecret            string   `toml:"client_secret"`
		Scopes                  []string `toml:"scopes"`
		TokenEndpointAuthMethod string   `toml:"token_endpoint_auth_method"`
	} `toml:"client"`

	SPIFFE struct {
		SocketPath         string `toml:"socket_path"`
		SVIDTimeoutSeconds int    `toml:"svid_timeout_seconds"`
		ServerID           string `toml:"server_id"`
	} `toml:"spiffe"`
}

// Load reads configuration from path, applies defaults, then validates.
func Load(path string) (*Config, error) {
	if path == "" {
		return nil, fmt.Errorf("config file path is required")
	}

	var tc tomlConfig

	meta, err := toml.DecodeFile(path, &tc)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file %q: %w", path, err)
	}

	cfg := tomlToConfig(&tc)
	cfg.hasCallback = meta.IsDefined("callback")
	cfg.hasClient = meta.IsDefined("client")
	cfg.hasSPIFFE = meta.IsDefined("spiffe")

	applyDefaults(cfg)

	if !meta.IsDefined("spiffe", "svid_timeout_seconds") {
		cfg.SPIFFE.SVIDTimeout = spiffe.DefaultSVIDTimeout
	}

	if err := validate(cfg); err != nil {
		return nil, err
	}

	return cfg, nil
}

func tomlToConfig(tc *tomlConfig) *Config {
	scopes := tc.Client.Scopes
	if scopes == nil {
		scopes = []string{}
	}

	return &Config{
		MCPURL:    strings.TrimSpace(tc.MCPURL),
		AllowHTTP: tc.AllowHTTP,
		LogLevel:  strings.TrimSpace(tc.LogLevel),
		LogFile:   strings.TrimSpace(tc.LogFile),
		AuthMode:  strings.TrimSpace(tc.AuthMode),
		Callback: CallbackConfig{
			Host:               strings.TrimSpace(tc.Callback.Host),
			Port:               tc.Callback.Port,
			Path:               strings.TrimSpace(tc.Callback.Path),
			AuthTimeoutSeconds: tc.Callback.AuthTimeoutSeconds,
		},
		Client: ClientConfig{
			ClientID:                strings.TrimSpace(tc.Client.ClientID),
			ClientSecret:            tc.Client.ClientSecret,
			Scopes:                  scopes,
			TokenEndpointAuthMethod: strings.TrimSpace(tc.Client.TokenEndpointAuthMethod),
		},
		SPIFFE: spiffe.Config{
			SocketPath:  strings.TrimSpace(tc.SPIFFE.SocketPath),
			SVIDTimeout: time.Duration(tc.SPIFFE.SVIDTimeoutSeconds) * time.Second,
		},
		spiffeServerID: strings.TrimSpace(tc.SPIFFE.ServerID),
	}
}

func applyDefaults(cfg *Config) {
	if cfg.LogLevel == "" {
		cfg.LogLevel = defaultLogLevel
	}

	if cfg.AuthMode == "" {
		cfg.AuthMode = defaultAuthMode
	}

	if cfg.Callback.Host == "" {
		cfg.Callback.Host = defaultCallbackHost
	}

	if cfg.Callback.Port == 0 {
		cfg.Callback.Port = defaultCallbackPort
	}

	if cfg.Callback.Path == "" {
		cfg.Callback.Path = defaultCallbackPath
	}

	if cfg.Callback.AuthTimeoutSeconds == 0 {
		cfg.Callback.AuthTimeoutSeconds = defaultAuthTimeout
	}

	if cfg.Client.Scopes == nil {
		cfg.Client.Scopes = []string{}
	}
}
