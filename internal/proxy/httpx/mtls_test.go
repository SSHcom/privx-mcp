package httpx

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// tlsTestClient returns an mTLS-style client that trusts srv's test certificate.
func tlsTestClient(srv *httptest.Server) *http.Client {
	trusted := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()

	return NewMTLSClient(trusted)
}

func TestNewMTLSClientUsesTLSConfig(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	resp, err := tlsTestClient(srv).Get(srv.URL)
	if err != nil {
		t.Fatalf("get: %v", err)
	}

	_ = resp.Body.Close()

	// The default client does not trust the test certificate, so success shows the TLS config was used.
	if _, err := NewMTLSClient(&tls.Config{MinVersion: tls.VersionTLS12}).Get(srv.URL); err == nil {
		t.Fatal("get with an untrusting TLS config succeeded")
	}
}

func TestNewMTLSClientRefusesLoopbackHTTP(t *testing.T) {
	t.Parallel()

	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	_, err := NewMTLSClient(&tls.Config{MinVersion: tls.VersionTLS12}).Get(srv.URL)
	if err == nil || !strings.Contains(err.Error(), "only https is allowed") {
		t.Fatalf("err = %v, want only https", err)
	}

	if called {
		t.Fatal("request reached the http server")
	}
}

func TestNewMTLSClientRefusesRedirectToHTTP(t *testing.T) {
	t.Parallel()

	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("redirect reached the http server")
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(plain.Close)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/mcp", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(srv.Close)

	_, err := tlsTestClient(srv).Get(srv.URL)
	if err == nil || !strings.Contains(err.Error(), "only https is allowed") {
		t.Fatalf("err = %v, want only https", err)
	}
}

func TestNewMTLSClientRefusesRedirectToOtherHost(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://other.example.example/mcp", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(srv.Close)

	_, err := tlsTestClient(srv).Get(srv.URL)
	if err == nil || !strings.Contains(err.Error(), "refusing redirect") {
		t.Fatalf("err = %v, want refusing redirect", err)
	}
}
