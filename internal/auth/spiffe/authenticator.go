package spiffe

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"

	"github.com/pmsshintegration/privx-mcp/internal/auth/oauth"
)

// ErrNoClientCertificate is returned for a request that did not come over TLS with a client certificate.
var ErrNoClientCertificate = errors.New("no TLS client certificate")

// Authenticator identifies the caller of an HTTP request by the X.509-SVID it presented in the TLS handshake.
type Authenticator struct {
	allowed  map[spiffeid.ID]struct{}
	identity Identity
}

// NewAuthenticator accepts the listed client SPIFFE IDs and gives each of them the claims for username.
func NewAuthenticator(allowed []spiffeid.ID, username string) *Authenticator {
	set := make(map[spiffeid.ID]struct{}, len(allowed))
	for _, id := range allowed {
		set[id] = struct{}{}
	}

	return &Authenticator{allowed: set, identity: NewIdentity(username)}
}

// Authenticate returns the claims for the request's caller. The TLS listener has already verified the certificate
// chain and the allow list during the handshake; the allow list is checked again here so that a listener set up without
// it cannot let a caller through.
func (a *Authenticator) Authenticate(r *http.Request) (*oauth.IdentityClaims, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil, ErrNoClientCertificate
	}

	id, err := x509svid.IDFromCert(r.TLS.PeerCertificates[0])
	if err != nil {
		return nil, fmt.Errorf("client certificate has no SPIFFE ID: %w", err)
	}

	if _, ok := a.allowed[id]; !ok {
		return nil, fmt.Errorf("SPIFFE ID %q is not in spiffe.allowed_ids", id)
	}

	return a.identity.Claims(id), nil
}
