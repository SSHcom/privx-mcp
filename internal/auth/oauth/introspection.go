package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/pmsshintegration/privx-mcp/internal/service/logging"
	"github.com/pmsshintegration/privx-mcp/internal/utils"
)

const (
	// defaultIntrospectionCacheTTL bounds how long an active introspection
	// result is reused. A revoked token stays accepted for at most this long.
	defaultIntrospectionCacheTTL = 60 * time.Second
	// maxIntrospectionCacheEntries caps memory used by cached results.
	maxIntrospectionCacheEntries = 10000
	// maxIntrospectionResponseBytes caps the introspection response body.
	maxIntrospectionResponseBytes = 1 << 20
)

// IntrospectionVerifierConfig configures RFC 7662 token introspection for
// opaque access tokens.
type IntrospectionVerifierConfig struct {
	Endpoint     string
	ClientID     string
	ClientSecret string
	// ExpectedIssuer is used when the response has no iss. When the response
	// has one, it must match, aside from one trailing slash.
	ExpectedIssuer string
	// ExpectedAudience must equal the response client_id or be listed in aud.
	ExpectedAudience string
	CacheTTL         time.Duration
	AllowHTTP        bool
	HTTPClient       *http.Client
	Now              func() time.Time
}

// IntrospectionVerifier verifies opaque access tokens at the provider's
// introspection endpoint and caches active results briefly.
type IntrospectionVerifier struct {
	endpoint         string
	clientID         string
	clientSecret     string
	expectedIssuer   string
	expectedAudience string
	cacheTTL         time.Duration
	client           *http.Client
	now              func() time.Time

	mu    sync.Mutex
	cache map[[sha256.Size]byte]introspectionCacheEntry
}

type introspectionCacheEntry struct {
	claims  *IdentityClaims
	expires time.Time
}

// NewIntrospectionVerifier constructs an introspection verifier.
func NewIntrospectionVerifier(cfg IntrospectionVerifierConfig) (*IntrospectionVerifier, error) {
	if _, err := utils.RequireHTTPURL(cfg.Endpoint, cfg.AllowHTTP); err != nil {
		return nil, fmt.Errorf("introspection endpoint: %w", err)
	}

	if strings.TrimSpace(cfg.ClientID) == "" || cfg.ClientSecret == "" {
		return nil, fmt.Errorf("introspection client id and secret are required")
	}

	if cfg.ExpectedIssuer == "" {
		return nil, fmt.Errorf("expected issuer is required")
	}

	if cfg.ExpectedAudience == "" {
		return nil, fmt.Errorf("expected audience is required")
	}

	ttl := cfg.CacheTTL
	if ttl <= 0 {
		ttl = defaultIntrospectionCacheTTL
	}

	client := cfg.HTTPClient
	if client == nil {
		client = utils.NewHTTPClient(cfg.AllowHTTP)
	}

	now := cfg.Now
	if now == nil {
		now = time.Now
	}

	return &IntrospectionVerifier{
		endpoint:         cfg.Endpoint,
		clientID:         strings.TrimSpace(cfg.ClientID),
		clientSecret:     cfg.ClientSecret,
		expectedIssuer:   cfg.ExpectedIssuer,
		expectedAudience: cfg.ExpectedAudience,
		cacheTTL:         ttl,
		client:           client,
		now:              now,
		cache:            map[[sha256.Size]byte]introspectionCacheEntry{},
	}, nil
}

// Verify introspects rawToken and returns its identity claims when active.
func (v *IntrospectionVerifier) Verify(ctx context.Context, rawToken string) (*IdentityClaims, error) {
	if strings.TrimSpace(rawToken) == "" {
		return nil, &VerificationError{Reason: "invalid_token", Message: "token is empty"}
	}

	key := sha256.Sum256([]byte(rawToken))
	if claims := v.cached(key); claims != nil {
		return claims, nil
	}

	resp, err := v.introspect(ctx, rawToken)
	if err != nil {
		logging.Warn("token introspection failed", "err", err)

		return nil, &VerificationError{Reason: "introspection_failed", Message: "token introspection failed"}
	}

	claims, exp, authErr := v.claimsFromResponse(resp)
	if authErr != nil {
		scope, _ := resp["scope"].(string)
		clientID, _ := resp["client_id"].(string)
		logging.Debug(
			"opaque token rejected",
			"reason", authErr.Reason,
			"client_id", clientID,
			"scope", scope,
			"available_claims", topLevelClaimKeys(resp),
		)

		return nil, authErr
	}

	v.store(key, claims, exp)
	logging.Debug("opaque token verified", "sub", claims.Subject)

	return claims, nil
}

// Close is a no-op; it lets the verifier share an interface with JWKS.
func (v *IntrospectionVerifier) Close() {}

func (v *IntrospectionVerifier) introspect(ctx context.Context, rawToken string) (map[string]any, error) {
	form := url.Values{}
	form.Set("token", rawToken)
	form.Set("token_type_hint", "access_token")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}

	// RFC 6749 section 2.3.1: form-encode the id and secret before base64.
	basic := url.QueryEscape(v.clientID) + ":" + url.QueryEscape(v.clientSecret)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(basic)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	httpResp, err := v.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = httpResp.Body.Close() }()

	if httpResp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(httpResp.Body, maxIntrospectionResponseBytes))

		return nil, fmt.Errorf("introspection endpoint returned status %d", httpResp.StatusCode)
	}

	var out map[string]any
	if err := json.NewDecoder(io.LimitReader(httpResp.Body, maxIntrospectionResponseBytes)).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode introspection response: %w", err)
	}

	return out, nil
}

func (v *IntrospectionVerifier) claimsFromResponse(resp map[string]any) (*IdentityClaims, time.Time, *VerificationError) {
	if active, _ := resp["active"].(bool); !active {
		return nil, time.Time{}, &VerificationError{Reason: "inactive", Message: "token is not active"}
	}

	var exp time.Time

	if raw, ok := resp["exp"].(float64); ok {
		exp = time.Unix(int64(raw), 0)
		if !v.now().Before(exp) {
			return nil, time.Time{}, &VerificationError{Reason: "expired", Message: "token has expired"}
		}
	}

	issuer := v.expectedIssuer

	if iss, ok := resp["iss"].(string); ok && strings.TrimSpace(iss) != "" {
		if !issuersEqual(iss, v.expectedIssuer) {
			return nil, time.Time{}, &VerificationError{Reason: "wrong_issuer", Message: "token issuer does not match expected issuer"}
		}

		issuer = iss
	}

	audience := introspectionAudience(resp["aud"])
	clientID, _ := resp["client_id"].(string)

	if clientID != v.expectedAudience && !containsString(audience, v.expectedAudience) {
		return nil, time.Time{}, &VerificationError{Reason: "wrong_audience", Message: "token audience does not match expected audience"}
	}

	sub, _ := resp["sub"].(string)
	if strings.TrimSpace(sub) == "" {
		return nil, time.Time{}, &VerificationError{Reason: "missing_subject", Message: "token subject is required"}
	}

	claims := &IdentityClaims{
		Subject:   sub,
		Issuer:    issuer,
		Audience:  audience,
		RawClaims: make(map[string]any, len(resp)),
	}

	for k, val := range resp {
		if k == "active" {
			continue
		}

		claims.RawClaims[k] = val
	}

	if email, ok := resp["email"].(string); ok {
		claims.Email = email
	}

	if name, ok := resp["preferred_username"].(string); ok {
		claims.UPN = name
	} else if name, ok := resp["upn"].(string); ok {
		claims.UPN = name
	}

	return claims, exp, nil
}

func (v *IntrospectionVerifier) cached(key [sha256.Size]byte) *IdentityClaims {
	v.mu.Lock()
	defer v.mu.Unlock()

	entry, ok := v.cache[key]
	if !ok {
		return nil
	}

	if !v.now().Before(entry.expires) {
		delete(v.cache, key)

		return nil
	}

	return entry.claims
}

func (v *IntrospectionVerifier) store(key [sha256.Size]byte, claims *IdentityClaims, exp time.Time) {
	now := v.now()

	expires := now.Add(v.cacheTTL)
	if !exp.IsZero() && exp.Before(expires) {
		expires = exp
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if len(v.cache) >= maxIntrospectionCacheEntries {
		for k, entry := range v.cache {
			if !now.Before(entry.expires) {
				delete(v.cache, k)
			}
		}

		if len(v.cache) >= maxIntrospectionCacheEntries {
			return
		}
	}

	v.cache[key] = introspectionCacheEntry{claims: claims, expires: expires}
}

func introspectionAudience(raw any) []string {
	switch aud := raw.(type) {
	case string:
		if aud == "" {
			return nil
		}

		return []string{aud}
	case []any:
		out := make([]string, 0, len(aud))

		for _, item := range aud {
			if text, ok := item.(string); ok && text != "" {
				out = append(out, text)
			}
		}

		return out
	}

	return nil
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}

	return false
}

// RoutingTokenVerifier sends JWT-shaped tokens to the JWKS verifier and other
// tokens to introspection. Without an introspection verifier every token goes
// to JWKS, which is the JWT-only behaviour.
type RoutingTokenVerifier struct {
	JWT    *JWKSTokenVerifier
	Opaque *IntrospectionVerifier
}

// Verify routes rawToken by shape.
func (r *RoutingTokenVerifier) Verify(ctx context.Context, rawToken string) (*IdentityClaims, error) {
	if r.Opaque != nil && !looksLikeJWT(rawToken) {
		return r.Opaque.Verify(ctx, rawToken)
	}

	return r.JWT.Verify(ctx, rawToken)
}

// Close stops background work in both verifiers.
func (r *RoutingTokenVerifier) Close() {
	r.JWT.Close()

	if r.Opaque != nil {
		r.Opaque.Close()
	}
}

// looksLikeJWT reports whether raw has the three dot-separated parts of a JWS
// compact serialization.
func looksLikeJWT(raw string) bool {
	return strings.Count(raw, ".") == 2
}
