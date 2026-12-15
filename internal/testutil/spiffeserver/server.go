// Package spiffeserver runs the real MCP server from internal/bootstrap in spiffe mode, for tests outside that package
// (the proxy's end-to-end tests in cmd/privx-mcp-proxy). PrivX is not contacted: permission lookups fail, so tools/list
// shows only the tools that need no PrivX permission, and tool calls fail after the request reaches the server.
//
// This package is only imported from *_test.go files.
package spiffeserver

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/SSHcom/privx-sdk-go/v2/restapi"
	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/pmsshintegration/privx-mcp/internal/bootstrap"
	"github.com/pmsshintegration/privx-mcp/internal/config"
)

// Options configure the server.
type Options struct {
	// SocketPath is the Workload API socket the server gets its SVID from.
	SocketPath string
	// AllowedIDs are the client SPIFFE IDs the server accepts ([spiffe] allowed_ids).
	AllowedIDs []string
	// Sessioned turns off stateless mode, so the server keeps MCP sessions and a client can end one.
	Sessioned bool
}

// Request is what the server saw of one request to /mcp, after the TLS handshake.
type Request struct {
	Method        string
	PeerID        string
	Authorization string
	SessionID     string
	Initialize    bool
}

// Server is a running MCP server.
type Server struct {
	// MCPURL is the server's /mcp endpoint, for example https://127.0.0.1:40123/mcp.
	MCPURL string

	mu       sync.Mutex
	requests []Request
	errorLog lockedBuffer
}

// Start runs the server until the test ends.
func Start(t *testing.T, opts Options) *Server {
	t.Helper()

	dir := t.TempDir()

	keyFile := filepath.Join(dir, "test.key")
	if err := os.WriteFile(keyFile, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}

	allowed := make([]string, 0, len(opts.AllowedIDs))
	for _, id := range opts.AllowedIDs {
		allowed = append(allowed, fmt.Sprintf("%q", id))
	}

	// rsa_key_file is not a key, and privx_base_url is a closed port, so a tool call fails at once when it signs in to PrivX.
	body := fmt.Sprintf(`
[server]
public_url = "https://127.0.0.1:8181"
auth_mode = "spiffe"
stateless = %t

[privx_auth]
privx_base_url = "https://127.0.0.1:1"
rsa_key_file = %q
rsa_key_id = "test-kid"

[permissions]
source_type = "LOCAL"

[spiffe]
socket_path = %q
svid_timeout_seconds = 5
username = "svc-mcp"
allowed_ids = [%s]
`, !opts.Sessioned, keyFile, opts.SocketPath, strings.Join(allowed, ", "))

	configPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(configPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.LoadConfig(configPath)
	if err != nil {
		t.Fatalf("load server config: %v", err)
	}

	server, cleanup, err := bootstrap.NewServerWithPermissionsConnector(cfg, noPrivX{})
	if err != nil {
		t.Fatalf("start MCP server: %v", err)
	}

	t.Cleanup(cleanup)

	s := &Server{}

	// Failed handshakes are logged through ErrorLog; keep them for the test to read.
	server.ErrorLog = log.New(&s.errorLog, "", 0)
	server.Handler = s.record(server.Handler)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	go func() { _ = server.ServeTLS(listener, "", "") }()

	s.MCPURL = "https://" + listener.Addr().String() + "/mcp"

	return s
}

// Requests returns the requests that reached the HTTP handler, in order.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]Request(nil), s.requests...)
}

// ErrorLog returns what the HTTP server logged, such as "TLS handshake error" for a refused client.
func (s *Server) ErrorLog() string {
	return s.errorLog.String()
}

func (s *Server) record(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen := Request{
			Method:        r.Method,
			Authorization: r.Header.Get("Authorization"),
			SessionID:     r.Header.Get("Mcp-Session-Id"),
		}

		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 && len(r.TLS.PeerCertificates[0].URIs) > 0 {
			if id, err := spiffeid.FromURI(r.TLS.PeerCertificates[0].URIs[0]); err == nil {
				seen.PeerID = id.String()
			}
		}

		if r.Body != nil {
			body, err := io.ReadAll(r.Body)
			if err == nil {
				seen.Initialize = bytes.Contains(body, []byte(`"method":"initialize"`))
			}

			r.Body = io.NopCloser(bytes.NewReader(body))
		}

		s.mu.Lock()
		s.requests = append(s.requests, seen)
		s.mu.Unlock()

		next.ServeHTTP(w, r)
	})
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}

var errNoPrivX = errors.New("no PrivX in this test")

// noPrivX is a PrivX connector whose every request fails.
type noPrivX struct{}

func (noPrivX) URL(string, ...interface{}) restapi.CURL { return noPrivXRequest{} }

type noPrivXRequest struct{}

func (r noPrivXRequest) Query(interface{}) restapi.CURL           { return r }
func (r noPrivXRequest) Header(string, string) restapi.CURL       { return r }
func (r noPrivXRequest) CookieJar(http.CookieJar) restapi.CURL    { return r }
func (noPrivXRequest) Status(...int) (http.Header, error)         { return nil, errNoPrivX }
func (noPrivXRequest) Get(interface{}) (http.Header, error)       { return nil, errNoPrivX }
func (noPrivXRequest) Delete(...interface{}) (http.Header, error) { return nil, errNoPrivX }
func (noPrivXRequest) Fetch() ([]byte, error)                     { return nil, errNoPrivX }
func (noPrivXRequest) Download(string) error                      { return errNoPrivX }

func (noPrivXRequest) Put(interface{}, ...interface{}) (http.Header, error) {
	return nil, errNoPrivX
}

func (noPrivXRequest) Post(interface{}, ...interface{}) (http.Header, error) {
	return nil, errNoPrivX
}
