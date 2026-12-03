package oauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testIntrospectIssuer   = "https://idp.example/oidc/tenant"
	testIntrospectAudience = "mcp-client"
)

type introspectionServer struct {
	*httptest.Server
	calls atomic.Int32
}

func newIntrospectionServer(t *testing.T, status int, body map[string]any) *introspectionServer {
	t.Helper()

	srv := &introspectionServer{}
	srv.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.calls.Add(1)

		id, secret, ok := r.BasicAuth()
		if !ok || id != "intro%2Fclient" || secret != "s%3Acret" {
			http.Error(w, "bad client auth", http.StatusUnauthorized)

			return
		}

		if err := r.ParseForm(); err != nil || r.PostForm.Get("token") == "" {
			http.Error(w, "missing token", http.StatusBadRequest)

			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(srv.Close)

	return srv
}

func newTestIntrospectionVerifier(t *testing.T, endpoint string, now func() time.Time) *IntrospectionVerifier {
	t.Helper()

	v, err := NewIntrospectionVerifier(IntrospectionVerifierConfig{
		Endpoint:         endpoint,
		ClientID:         "intro/client",
		ClientSecret:     "s:cret",
		ExpectedIssuer:   testIntrospectIssuer,
		ExpectedAudience: testIntrospectAudience,
		Now:              now,
	})
	if err != nil {
		t.Fatalf("NewIntrospectionVerifier: %v", err)
	}

	return v
}

func activeResponse(now time.Time) map[string]any {
	return map[string]any{
		"active":             true,
		"client_id":          testIntrospectAudience,
		"sub":                "889a5cf4",
		"preferred_username": "alice",
		"email":              "alice@example.com",
		"exp":                now.Add(5 * time.Minute).Unix(),
		"privx_roles":        []any{"privx-user"},
	}
}

func TestIntrospectionVerifier_ActiveTokenAndCache(t *testing.T) {
	now := time.Now()
	srv := newIntrospectionServer(t, http.StatusOK, activeResponse(now))
	v := newTestIntrospectionVerifier(t, srv.URL, func() time.Time { return now })

	for range 2 {
		claims, err := v.Verify(context.Background(), "opaque-token")
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}

		if claims.Subject != "889a5cf4" || claims.UPN != "alice" || claims.Email != "alice@example.com" {
			t.Fatalf("unexpected claims: %+v", claims)
		}

		if claims.Issuer != testIntrospectIssuer {
			t.Fatalf("issuer = %q, want configured issuer", claims.Issuer)
		}

		if _, ok := claims.RawClaims["active"]; ok {
			t.Fatalf("raw claims must not include active")
		}

		if _, ok := claims.RawClaims["privx_roles"]; !ok {
			t.Fatalf("raw claims must keep provider claims")
		}
	}

	if got := srv.calls.Load(); got != 1 {
		t.Fatalf("introspection calls = %d, want 1 (second call cached)", got)
	}
}

func TestIntrospectionVerifier_CacheExpires(t *testing.T) {
	now := time.Now()
	srv := newIntrospectionServer(t, http.StatusOK, activeResponse(now))
	current := now
	v := newTestIntrospectionVerifier(t, srv.URL, func() time.Time { return current })

	if _, err := v.Verify(context.Background(), "opaque-token"); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	current = now.Add(defaultIntrospectionCacheTTL + time.Second)

	if _, err := v.Verify(context.Background(), "opaque-token"); err != nil {
		t.Fatalf("Verify after TTL: %v", err)
	}

	if got := srv.calls.Load(); got != 2 {
		t.Fatalf("introspection calls = %d, want 2", got)
	}
}

func TestIntrospectionVerifier_Rejections(t *testing.T) {
	now := time.Now()

	cases := []struct {
		name   string
		status int
		mutate func(map[string]any)
		reason string
	}{
		{"inactive", http.StatusOK, func(m map[string]any) { m["active"] = false }, "inactive"},
		{"active missing", http.StatusOK, func(m map[string]any) { delete(m, "active") }, "inactive"},
		{"expired", http.StatusOK, func(m map[string]any) { m["exp"] = now.Add(-time.Second).Unix() }, "expired"},
		{"wrong client", http.StatusOK, func(m map[string]any) { m["client_id"] = "other" }, "wrong_audience"},
		{"wrong issuer", http.StatusOK, func(m map[string]any) { m["iss"] = "https://evil.example" }, "wrong_issuer"},
		{"missing sub", http.StatusOK, func(m map[string]any) { delete(m, "sub") }, "missing_subject"},
		{"server error", http.StatusInternalServerError, func(map[string]any) {}, "introspection_failed"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := activeResponse(now)
			tc.mutate(body)
			srv := newIntrospectionServer(t, tc.status, body)
			v := newTestIntrospectionVerifier(t, srv.URL, func() time.Time { return now })

			_, err := v.Verify(context.Background(), "opaque-token")

			var vErr *VerificationError
			if !errors.As(err, &vErr) || vErr.Reason != tc.reason {
				t.Fatalf("err = %v, want reason %q", err, tc.reason)
			}

			if _, err := v.Verify(context.Background(), "opaque-token"); err == nil {
				t.Fatalf("rejected token must not be cached as valid")
			}
		})
	}
}

func TestIntrospectionVerifier_AudienceAndIssuerVariants(t *testing.T) {
	now := time.Now()
	body := activeResponse(now)
	body["client_id"] = "other"
	body["aud"] = []any{"x", testIntrospectAudience}
	body["iss"] = testIntrospectIssuer + "/"

	srv := newIntrospectionServer(t, http.StatusOK, body)
	v := newTestIntrospectionVerifier(t, srv.URL, func() time.Time { return now })

	claims, err := v.Verify(context.Background(), "opaque-token")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	if claims.Issuer != testIntrospectIssuer+"/" {
		t.Fatalf("issuer = %q, want the response iss", claims.Issuer)
	}
}

func TestRoutingTokenVerifier_RoutesByShape(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	jwksServer := testJWKSServer(t, &key.PublicKey, "kid-1")

	jwtVerifier, err := NewJWKSTokenVerifier(JWKSTokenVerifierConfig{
		JWKSURI:          jwksServer.URL,
		ExpectedIssuer:   testIntrospectIssuer,
		ExpectedAudience: testIntrospectAudience,
	})
	if err != nil {
		t.Fatalf("NewJWKSTokenVerifier: %v", err)
	}

	now := time.Now()
	srv := newIntrospectionServer(t, http.StatusOK, activeResponse(now))
	router := &RoutingTokenVerifier{
		JWT:    jwtVerifier,
		Opaque: newTestIntrospectionVerifier(t, srv.URL, func() time.Time { return now }),
	}
	defer router.Close()

	if _, err := router.Verify(context.Background(), "aaa.bbb.ccc"); err == nil {
		t.Fatalf("malformed JWT must be rejected by the JWKS verifier")
	}

	if got := srv.calls.Load(); got != 0 {
		t.Fatalf("JWT-shaped token reached introspection")
	}

	if _, err := router.Verify(context.Background(), "opaque-token"); err != nil {
		t.Fatalf("opaque token: %v", err)
	}

	if got := srv.calls.Load(); got != 1 {
		t.Fatalf("introspection calls = %d, want 1", got)
	}
}

func TestNewIntrospectionVerifier_RequiresSettings(t *testing.T) {
	base := IntrospectionVerifierConfig{
		Endpoint:         "https://idp.example/introspect",
		ClientID:         "c",
		ClientSecret:     "s",
		ExpectedIssuer:   testIntrospectIssuer,
		ExpectedAudience: testIntrospectAudience,
	}

	mutations := map[string]func(*IntrospectionVerifierConfig){
		"endpoint": func(c *IntrospectionVerifierConfig) { c.Endpoint = "" },
		"http":     func(c *IntrospectionVerifierConfig) { c.Endpoint = "http://idp.example/introspect" },
		"id":       func(c *IntrospectionVerifierConfig) { c.ClientID = "" },
		"secret":   func(c *IntrospectionVerifierConfig) { c.ClientSecret = "" },
		"issuer":   func(c *IntrospectionVerifierConfig) { c.ExpectedIssuer = "" },
		"audience": func(c *IntrospectionVerifierConfig) { c.ExpectedAudience = "" },
	}

	for name, mutate := range mutations {
		cfg := base
		mutate(&cfg)

		if _, err := NewIntrospectionVerifier(cfg); err == nil {
			t.Fatalf("%s: expected error", name)
		}
	}
}
