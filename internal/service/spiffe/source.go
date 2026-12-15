// Package spiffe gets the process's X.509-SVID from the local SPIRE Agent over the SPIFFE Workload API.
// The MCP server and the proxy both use it. The agent decides which identity, if any, the calling process gets.
package spiffe

import (
	"context"
	"crypto/tls"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"

	"github.com/pmsshintegration/privx-mcp/internal/service/logging"
)

// DefaultSVIDTimeout is how long NewSource waits for the first SVID when the configuration does not say.
const DefaultSVIDTimeout = 30 * time.Second

// Config selects the SPIRE Agent to ask for an identity.
type Config struct {
	// SocketPath is the absolute path of the agent's Workload API Unix socket.
	SocketPath string
	// SVIDTimeout is how long NewSource waits for the first SVID.
	SVIDTimeout time.Duration
}

// Validate checks the settings. section is the config section name used in error messages, e.g. "spiffe".
func (c Config) Validate(section string) error {
	if strings.TrimSpace(c.SocketPath) == "" {
		return fmt.Errorf("%s.socket_path is required", section)
	}

	if !filepath.IsAbs(c.SocketPath) {
		return fmt.Errorf("%s.socket_path must be an absolute path (got %q)", section, c.SocketPath)
	}

	if c.SVIDTimeout <= 0 {
		return fmt.Errorf("%s.svid_timeout_seconds must be positive", section)
	}

	return nil
}

// Source holds the process's current X.509-SVID and trust bundle, and keeps them up to date as the agent rotates them.
type Source struct {
	x509 *workloadapi.X509Source
	stop context.CancelFunc
	done chan struct{}
}

// NewSource connects to the agent and waits until it returns an SVID, for at most cfg.SVIDTimeout.
// A process the agent does not recognise gets no SVID, so NewSource fails with a timeout.
func NewSource(ctx context.Context, cfg Config) (*Source, error) {
	if err := cfg.Validate("spiffe"); err != nil {
		return nil, err
	}

	waitCtx, cancel := context.WithTimeout(ctx, cfg.SVIDTimeout)
	defer cancel()

	x509Source, err := workloadapi.NewX509Source(waitCtx,
		workloadapi.WithClientOptions(workloadapi.WithAddr("unix://"+cfg.SocketPath)),
	)
	if err != nil {
		return nil, fmt.Errorf(
			"no X.509-SVID from the SPIFFE Workload API at %q within %s (is the agent running, and does a registration entry match this process?): %w",
			cfg.SocketPath, cfg.SVIDTimeout, err,
		)
	}

	svid, err := x509Source.GetX509SVID()
	if err != nil {
		_ = x509Source.Close()

		return nil, fmt.Errorf("read X.509-SVID: %w", err)
	}

	logSVID("SPIFFE SVID received", svid)

	watchCtx, stop := context.WithCancel(context.Background())
	s := &Source{x509: x509Source, stop: stop, done: make(chan struct{})}

	go s.watch(watchCtx, serial(svid))

	return s, nil
}

// ID returns the SPIFFE ID of the current SVID, or the zero ID if the source is closed.
func (s *Source) ID() spiffeid.ID {
	svid, err := s.x509.GetX509SVID()
	if err != nil {
		return spiffeid.ID{}
	}

	return svid.ID
}

// ServerTLSConfig returns TLS settings for a server that requires a client X.509-SVID. The client certificate must chain
// to the trust bundle for its trust domain and carry one of the allowed SPIFFE IDs; any other client is refused in the
// handshake. The server presents its own SVID. Both follow rotation, so no restart is needed.
func (s *Source) ServerTLSConfig(allowed []spiffeid.ID) *tls.Config {
	cfg := tlsconfig.MTLSServerConfig(s.x509, s.x509, tlsconfig.AuthorizeOneOf(allowed...))
	cfg.MinVersion = tls.VersionTLS12

	return cfg
}

// ClientTLSConfig returns TLS settings for a client that presents its own X.509-SVID and accepts only a server whose
// certificate chains to the trust bundle for its trust domain and carries serverID. The SPIFFE ID check takes the place
// of the hostname check. Both sides follow rotation: each new connection uses the current SVID and bundle.
func (s *Source) ClientTLSConfig(serverID spiffeid.ID) *tls.Config {
	cfg := tlsconfig.MTLSClientConfig(s.x509, s.x509, tlsconfig.AuthorizeID(serverID))
	cfg.MinVersion = tls.VersionTLS12

	return cfg
}

// Close stops watching for updates and closes the connection to the agent.
func (s *Source) Close() error {
	s.stop()
	<-s.done

	return s.x509.Close()
}

// watch logs each new SVID the agent sends. The agent rotates SVIDs well before they expire.
func (s *Source) watch(ctx context.Context, lastSerial string) {
	defer close(s.done)

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.x509.Updated():
		}

		svid, err := s.x509.GetX509SVID()
		if err != nil {
			logging.Warn("cannot read SPIFFE SVID", "err", err)

			continue
		}

		if current := serial(svid); current != lastSerial {
			lastSerial = current

			logSVID("SPIFFE SVID rotated", svid)
		}
	}
}

func serial(svid *x509svid.SVID) string {
	return svid.Certificates[0].SerialNumber.String()
}

func logSVID(msg string, svid *x509svid.SVID) {
	leaf := svid.Certificates[0]
	logging.Info(msg,
		"spiffe_id", svid.ID.String(),
		"serial", leaf.SerialNumber.String(),
		"not_after", leaf.NotAfter.UTC().Format(time.RFC3339),
	)
}
