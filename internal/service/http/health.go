package http

import (
	"fmt"
	stdhttp "net/http"
)

// HealthRoute mounts an unauthenticated liveness endpoint at path. It answers GET and HEAD with 200 "ok" once the
// server is serving, for load balancer and orchestrator probes. It reports nothing about PrivX or the identity
// provider.
func HealthRoute(path string) RouteRegistrar {
	return func(mux *stdhttp.ServeMux) error {
		if path == "" {
			return fmt.Errorf("health path is required")
		}

		mux.HandleFunc(path, func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			if r.Method != stdhttp.MethodGet && r.Method != stdhttp.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				stdhttp.Error(w, stdhttp.StatusText(stdhttp.StatusMethodNotAllowed), stdhttp.StatusMethodNotAllowed)

				return
			}

			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(stdhttp.StatusOK)

			if r.Method == stdhttp.MethodGet {
				_, _ = w.Write([]byte("ok\n"))
			}
		})

		return nil
	}
}
