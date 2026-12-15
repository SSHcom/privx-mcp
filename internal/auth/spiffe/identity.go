// Package spiffe turns an authorized SPIFFE caller into identity claims for the PrivX user configured in [spiffe].username.
// The caller's SPIFFE ID decides only whether it may connect: every accepted caller acts as that one user.
package spiffe

import (
	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/pmsshintegration/privx-mcp/internal/auth/oauth"
)

// Issuer is the synthetic issuer placed on claims for an accepted SPIFFE caller.
const Issuer = "privx-mcp-spiffe"

// RawClaimSPIFFEID is the RawClaims key that holds the caller's SPIFFE ID, for logging.
const RawClaimSPIFFEID = "spiffe_id"

// Identity builds the claims for the configured PrivX user.
type Identity struct {
	username string
}

// NewIdentity returns an Identity for username, the value of [spiffe].username.
func NewIdentity(username string) Identity {
	return Identity{username: username}
}

// Claims returns the claims for a caller whose SPIFFE ID is already verified and authorized. The username goes in
// Subject, Email and UPN like in the m2m modes, so the runtime finds the user by username and permissions.source_type,
// and the PrivX token exchange runs for the same username.
func (i Identity) Claims(caller spiffeid.ID) *oauth.IdentityClaims {
	return &oauth.IdentityClaims{
		Issuer:    Issuer,
		Subject:   i.username,
		Email:     i.username,
		UPN:       i.username,
		RawClaims: map[string]any{RawClaimSPIFFEID: caller.String()},
	}
}
