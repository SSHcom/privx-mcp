package spiffe

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pmsshintegration/privx-mcp/internal/testutil/fakeworkloadapi"
)

func TestNewSourceReceivesSVID(t *testing.T) {
	api := fakeworkloadapi.Start(t, "spiffe://demo/mcp-server")

	source, err := NewSource(context.Background(), Config{SocketPath: api.SocketPath, SVIDTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("NewSource() error = %v", err)
	}
	defer func() { _ = source.Close() }()

	if got := source.ID().String(); got != "spiffe://demo/mcp-server" {
		t.Errorf("ID() = %q, want spiffe://demo/mcp-server", got)
	}
}

func TestNewSourceFollowsRotation(t *testing.T) {
	api := fakeworkloadapi.Start(t, "spiffe://demo/mcp-proxy")

	source, err := NewSource(context.Background(), Config{SocketPath: api.SocketPath, SVIDTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("NewSource() error = %v", err)
	}
	defer func() { _ = source.Close() }()

	before, err := source.x509.GetX509SVID()
	if err != nil {
		t.Fatal(err)
	}

	api.Rotate()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		after, err := source.x509.GetX509SVID()
		if err != nil {
			t.Fatal(err)
		}

		if serial(after) != serial(before) {
			return
		}

		time.Sleep(10 * time.Millisecond)
	}

	t.Fatal("SVID was not rotated")
}

func TestNewSourceFailsForUnregisteredWorkload(t *testing.T) {
	api := fakeworkloadapi.Start(t, "")

	_, err := NewSource(context.Background(), Config{SocketPath: api.SocketPath, SVIDTimeout: 300 * time.Millisecond})
	if err == nil {
		t.Fatal("NewSource() error = nil, want timeout")
	}

	if !strings.Contains(err.Error(), "registration entry") {
		t.Errorf("error = %v, want a hint about the registration entry", err)
	}
}

func TestConfigValidate(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want string
	}{
		{"missing socket", Config{SVIDTimeout: time.Second}, "spiffe.socket_path is required"},
		{"relative socket", Config{SocketPath: "run/api.sock", SVIDTimeout: time.Second}, "must be an absolute path"},
		{"zero timeout", Config{SocketPath: "/run/api.sock"}, "spiffe.svid_timeout_seconds must be positive"},
		{"valid", Config{SocketPath: "/run/api.sock", SVIDTimeout: time.Second}, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.Validate("spiffe")
			if tt.want == "" {
				if err != nil {
					t.Fatalf("Validate() error = %v, want nil", err)
				}

				return
			}

			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate() error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestNewSourceFailsWithoutAgent(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "missing.sock")

	_, err := NewSource(context.Background(), Config{SocketPath: socket, SVIDTimeout: 300 * time.Millisecond})
	if err == nil {
		t.Fatal("NewSource() error = nil, want an error when no agent listens on the socket")
	}

	if !strings.Contains(err.Error(), "is the agent running") {
		t.Errorf("error = %v, want a hint about the agent", err)
	}
}
