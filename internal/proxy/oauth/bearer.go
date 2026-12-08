package oauth

import (
	"log/slog"
	"strings"
	"time"

	"github.com/pmsshintegration/privx-mcp/internal/service/jwtcheck"
)

// selectBearer picks the token the proxy sends to the MCP server as
// Authorization: Bearer, and the time it expires.
//
// A JWT access token is always sent, because it is the token OAuth intends for
// APIs and the one [oauth].audience is configured for. When the access token
// is opaque (PrivX) and the response carries a JWT ID token, the ID token is
// sent instead, so the server can verify it locally with JWKS rather than
// through introspection. Otherwise the opaque access token is sent.
//
// When the ID token is chosen, expiry is the earlier of accessExpiresAt and the
// ID token's exp. The exp is read without verification; the server verifies.
func selectBearer(grant, accessToken, idToken string, accessExpiresAt, now time.Time) (string, time.Time) {
	idExp, reason := idTokenExpiry(accessToken, idToken, now)
	if idExp.IsZero() {
		slog.Info("oauth bearer token selected", "grant_type", grant, "token", "access_token", "reason", reason)

		return accessToken, accessExpiresAt
	}

	expiresAt := accessExpiresAt
	if idExp.Before(expiresAt) {
		expiresAt = idExp
	}

	slog.Info(
		"oauth bearer token selected",
		"grant_type", grant,
		"token", "id_token",
		"reason", reason,
		"expires_at", expiresAt.Format(time.RFC3339),
	)

	return idToken, expiresAt
}

// idTokenExpiry returns the exp of idToken when it should be sent instead of
// accessToken, or a zero time when the access token should be sent. The reason
// explains the choice for the log.
func idTokenExpiry(accessToken, idToken string, now time.Time) (time.Time, string) {
	switch {
	case looksLikeJWT(accessToken):
		return time.Time{}, "access token is a JWT"
	case idToken == "":
		return time.Time{}, "access token is opaque and the response has no id_token"
	case !looksLikeJWT(idToken):
		return time.Time{}, "access token is opaque and id_token is not a JWT"
	}

	claims, err := jwtcheck.ParseUnverified(idToken)
	if err != nil {
		return time.Time{}, "access token is opaque and id_token does not parse"
	}

	exp, err := claims.GetExpirationTime()
	if err != nil || exp == nil {
		return time.Time{}, "access token is opaque and id_token has no exp"
	}

	if !exp.After(now) {
		return time.Time{}, "access token is opaque and id_token has expired"
	}

	return exp.UTC(), "access token is opaque"
}

// looksLikeJWT reports whether raw has the three dot-separated parts of a JWS
// compact serialization. It matches the server's test in internal/auth/oauth,
// so proxy and server agree on which tokens are JWTs.
func looksLikeJWT(raw string) bool {
	return strings.Count(raw, ".") == 2
}
