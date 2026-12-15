// Package fakeworkloadapi is a test-only SPIFFE Workload API on a Unix socket.
// It issues X.509-SVIDs from an in-memory CA, as a SPIRE Agent would for a registered workload.
package fakeworkloadapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Server is a running fake Workload API.
type Server struct {
	// SocketPath is the absolute path of the Unix socket.
	SocketPath string

	t      *testing.T
	caKey  *ecdsa.PrivateKey
	caCert *x509.Certificate

	mu      sync.Mutex
	id      string // empty: the caller is not registered and gets no SVID
	serial  int64
	streams map[chan *workload.X509SVIDResponse]struct{}

	workload.UnimplementedSpiffeWorkloadAPIServer
}

// Start serves the Workload API until the test ends. id is the SPIFFE ID issued to every caller,
// for example "spiffe://demo/mcp-server". An empty id makes the server deny every caller, as an
// agent does for a process without a registration entry.
func Start(t *testing.T, id string) *Server {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fake SPIFFE CA"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}

	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	return serve(t, id, caKey, caCert)
}

// Sibling serves a second Workload API that issues id from the same CA, as a second SPIRE Agent in the same trust
// domain does. Workloads of the two servers have different IDs and trust each other.
func (s *Server) Sibling(t *testing.T, id string) *Server {
	t.Helper()

	return serve(t, id, s.caKey, s.caCert)
}

func serve(t *testing.T, id string, caKey *ecdsa.PrivateKey, caCert *x509.Certificate) *Server {
	t.Helper()

	// Unix socket paths are limited to about 100 bytes, and t.TempDir() can be longer.
	dir, err := os.MkdirTemp("", "wlapi")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	s := &Server{
		SocketPath: filepath.Join(dir, "api.sock"),
		t:          t,
		caKey:      caKey,
		caCert:     caCert,
		id:         id,
		serial:     1,
		streams:    map[chan *workload.X509SVIDResponse]struct{}{},
	}

	listener, err := net.Listen("unix", s.SocketPath)
	if err != nil {
		t.Fatal(err)
	}

	grpcServer := grpc.NewServer()
	workload.RegisterSpiffeWorkloadAPIServer(grpcServer, s)

	go func() { _ = grpcServer.Serve(listener) }()

	t.Cleanup(grpcServer.Stop)

	return s
}

// Rotate issues a new SVID with the current ID and sends it to every connected workload.
func (s *Server) Rotate() {
	s.mu.Lock()
	defer s.mu.Unlock()

	resp := s.responseLocked()
	for ch := range s.streams {
		ch <- resp
	}
}

// FetchX509SVID implements the Workload API: one response now, and one per Rotate.
func (s *Server) FetchX509SVID(_ *workload.X509SVIDRequest, stream grpc.ServerStreamingServer[workload.X509SVIDResponse]) error {
	s.mu.Lock()
	if s.id == "" {
		s.mu.Unlock()

		return status.Error(codes.PermissionDenied, "no identity issued")
	}

	first := s.responseLocked()
	updates := make(chan *workload.X509SVIDResponse, 8)
	s.streams[updates] = struct{}{}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.streams, updates)
		s.mu.Unlock()
	}()

	if err := stream.Send(first); err != nil {
		return err
	}

	for {
		select {
		case <-stream.Context().Done():
			return nil
		case resp := <-updates:
			if err := stream.Send(resp); err != nil {
				return err
			}
		}
	}
}

func (s *Server) responseLocked() *workload.X509SVIDResponse {
	s.serial++

	certDER, keyDER := s.issue(s.id, s.serial)

	return &workload.X509SVIDResponse{
		Svids: []*workload.X509SVID{{
			SpiffeId:    s.id,
			X509Svid:    certDER,
			X509SvidKey: keyDER,
			Bundle:      s.caCert.Raw,
		}},
	}
}

// IssueSVID returns an X.509-SVID for id from this server's CA, for example a client certificate in an mTLS test.
func (s *Server) IssueSVID(id string) *x509svid.SVID {
	s.t.Helper()

	s.mu.Lock()
	s.serial++
	serial := s.serial
	s.mu.Unlock()

	certDER, keyDER := s.issue(id, serial)

	svid, err := x509svid.ParseRaw(certDER, keyDER)
	if err != nil {
		s.t.Fatal(err)
	}

	return svid
}

// Bundle returns the trust bundle for the server's CA, in the trust domain of td.
func (s *Server) Bundle(td string) *x509bundle.Bundle {
	s.t.Helper()

	trustDomain, err := spiffeid.TrustDomainFromString(td)
	if err != nil {
		s.t.Fatal(err)
	}

	return x509bundle.FromX509Authorities(trustDomain, []*x509.Certificate{s.caCert})
}

// issue returns a DER certificate for id, signed by the CA, and its PKCS#8 DER key.
func (s *Server) issue(id string, serial int64) ([]byte, []byte) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		s.t.Fatal(err)
	}

	uri, err := url.Parse(id)
	if err != nil {
		s.t.Fatal(err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(5 * time.Minute),
		URIs:         []*url.URL{uri},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageKeyAgreement,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, s.caCert, &key.PublicKey, s.caKey)
	if err != nil {
		s.t.Fatal(err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		s.t.Fatal(err)
	}

	return certDER, keyDER
}
