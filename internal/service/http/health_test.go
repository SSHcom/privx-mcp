package http

import (
	stdhttp "net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthRoute(t *testing.T) {
	mux, err := NewMux(HealthRoute("/healthz"))
	if err != nil {
		t.Fatalf("NewMux: %v", err)
	}

	cases := []struct {
		method   string
		wantCode int
		wantBody string
	}{
		{stdhttp.MethodGet, stdhttp.StatusOK, "ok\n"},
		{stdhttp.MethodHead, stdhttp.StatusOK, ""},
		{stdhttp.MethodPost, stdhttp.StatusMethodNotAllowed, "Method Not Allowed\n"},
	}

	for _, tc := range cases {
		t.Run(tc.method, func(t *testing.T) {
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest(tc.method, "/healthz", stdhttp.NoBody))

			if rec.Code != tc.wantCode {
				t.Fatalf("code: got %d, want %d", rec.Code, tc.wantCode)
			}

			if got := rec.Body.String(); got != tc.wantBody {
				t.Fatalf("body: got %q, want %q", got, tc.wantBody)
			}
		})
	}
}

func TestHealthRouteRequiresPath(t *testing.T) {
	if _, err := NewMux(HealthRoute("")); err == nil {
		t.Fatal("expected an error for an empty path")
	}
}
