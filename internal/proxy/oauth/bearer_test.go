package oauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// fakeJWT builds an unsigned three-part token with the given exp. The proxy
// never verifies signatures, so the signature part is a placeholder.
func fakeJWT(t *testing.T, exp time.Time) string {
	t.Helper()

	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))

	claims, err := json.Marshal(map[string]any{"sub": "user", "exp": exp.Unix()})
	if err != nil {
		t.Fatal(err)
	}

	return header + "." + base64.RawURLEncoding.EncodeToString(claims) + ".sig"
}

func TestTokenRequest_BearerSelection(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	accessExp := now.Add(5 * time.Minute)
	jwtAccess := fakeJWT(t, now.Add(time.Hour))
	idToken := fakeJWT(t, now.Add(time.Hour))
	shortIDToken := fakeJWT(t, now.Add(2*time.Minute))
	expiredIDToken := fakeJWT(t, now.Add(-time.Minute))

	tests := []struct {
		name       string
		grant      string
		response   map[string]any
		wantBearer string
		wantExp    time.Time
	}{
		{
			name:       "JWT access token wins over ID token",
			grant:      "authorization_code",
			response:   map[string]any{"access_token": jwtAccess, "id_token": idToken},
			wantBearer: jwtAccess,
			wantExp:    accessExp,
		},
		{
			name:       "opaque access token with ID token",
			grant:      "authorization_code",
			response:   map[string]any{"access_token": "opaque", "id_token": idToken},
			wantBearer: idToken,
			wantExp:    accessExp,
		},
		{
			name:       "opaque access token with ID token on refresh",
			grant:      "refresh_token",
			response:   map[string]any{"access_token": "opaque", "id_token": idToken},
			wantBearer: idToken,
			wantExp:    accessExp,
		},
		{
			name:       "ID token expiring before access token",
			grant:      "refresh_token",
			response:   map[string]any{"access_token": "opaque", "id_token": shortIDToken},
			wantBearer: shortIDToken,
			wantExp:    now.Add(2 * time.Minute),
		},
		{
			name:       "opaque access token without ID token",
			grant:      "refresh_token",
			response:   map[string]any{"access_token": "opaque"},
			wantBearer: "opaque",
			wantExp:    accessExp,
		},
		{
			name:       "opaque ID token",
			grant:      "authorization_code",
			response:   map[string]any{"access_token": "opaque", "id_token": "also-opaque"},
			wantBearer: "opaque",
			wantExp:    accessExp,
		},
		{
			name:       "ID token without exp",
			grant:      "authorization_code",
			response:   map[string]any{"access_token": "opaque", "id_token": "e30.e30.sig"},
			wantBearer: "opaque",
			wantExp:    accessExp,
		},
		{
			name:       "expired ID token",
			grant:      "authorization_code",
			response:   map[string]any{"access_token": "opaque", "id_token": expiredIDToken},
			wantBearer: "opaque",
			wantExp:    accessExp,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			body := map[string]any{"token_type": "Bearer", "expires_in": 300}
			for k, v := range tt.response {
				body[k] = v
			}

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(body)
			}))
			t.Cleanup(srv.Close)

			tok, err := tokenRequest(
				context.Background(),
				srv.Client(),
				srv.URL,
				clientAuth{
					ClientID:                "proxy",
					ClientSecret:            "s3cret",
					TokenEndpointAuthMethod: "client_secret_post",
				},
				url.Values{"grant_type": []string{tt.grant}},
				now,
			)
			if err != nil {
				t.Fatal(err)
			}

			if tok.AccessToken != tt.wantBearer {
				t.Errorf("bearer = %q, want %q", tok.AccessToken, tt.wantBearer)
			}

			if !tok.ExpiresAt.Equal(tt.wantExp) {
				t.Errorf("expires_at = %s, want %s", tok.ExpiresAt, tt.wantExp)
			}
		})
	}
}
