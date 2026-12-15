package spiffe

import (
	"testing"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

func TestIdentityClaims(t *testing.T) {
	caller := spiffeid.RequireFromString("spiffe://demo/mcp-proxy")

	claims := NewIdentity("svc-mcp").Claims(caller)

	if claims.Issuer != Issuer || claims.Subject != "svc-mcp" || claims.Email != "svc-mcp" || claims.UPN != "svc-mcp" {
		t.Fatalf("claims = %+v", claims)
	}

	if claims.RawClaims[RawClaimSPIFFEID] != "spiffe://demo/mcp-proxy" {
		t.Fatalf("spiffe_id = %v", claims.RawClaims[RawClaimSPIFFEID])
	}
}
