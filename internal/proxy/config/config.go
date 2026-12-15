// Package config loads and validates the PrivX MCP stdio proxy TOML file.
package config

import (
	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/pmsshintegration/privx-mcp/internal/service/spiffe"
)

const (
	defaultCallbackHost = "localhost"
	defaultCallbackPath = "/oauth/callback"
	defaultCallbackPort = 3334
	defaultAuthTimeout  = 60
	defaultLogLevel     = "info"
	defaultAuthMode     = "oauth"
)

// Config is the complete proxy configuration.
type Config struct {
	MCPURL    string
	AllowHTTP bool
	LogLevel  string
	LogFile   string
	// AuthMode is "oauth" (default) or "spiffe". oauth uses [callback] and [client]; spiffe uses [spiffe].
	AuthMode string
	Callback CallbackConfig
	Client   ClientConfig
	// SPIFFE selects the local SPIRE Agent. Used only when AuthMode is "spiffe".
	SPIFFE spiffe.Config
	// SPIFFEServerID is the only SPIFFE ID the proxy accepts from the MCP server, from [spiffe] server_id.
	// Set only when AuthMode is "spiffe".
	SPIFFEServerID spiffeid.ID

	// spiffeServerID is server_id as written in the file; validate parses it into SPIFFEServerID.
	spiffeServerID string

	// Which sections the file contains, so validate can reject the ones the auth mode does not use.
	hasCallback, hasClient, hasSPIFFE bool
}

// CallbackConfig is the loopback OAuth callback listener.
type CallbackConfig struct {
	Host               string
	Port               int
	Path               string
	AuthTimeoutSeconds int
}

// ClientConfig is the static OAuth client identity.
type ClientConfig struct {
	ClientID                string
	ClientSecret            string
	Scopes                  []string
	TokenEndpointAuthMethod string
}
