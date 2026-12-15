package runtime

import (
	"context"
	"testing"

	"github.com/SSHcom/privx-sdk-go/v2/api/rolestore"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/pmsshintegration/privx-mcp/internal/auth"
	spiffeauth "github.com/pmsshintegration/privx-mcp/internal/auth/spiffe"
	"github.com/pmsshintegration/privx-mcp/internal/config"
	"github.com/pmsshintegration/privx-mcp/internal/mcp/registry"
	"github.com/pmsshintegration/privx-mcp/internal/testutil/testconn"
)

// TestAuthMiddleware_SPIFFEUserMustBeTheSameForToolsAndConnector checks that a SPIFFE caller acts as [spiffe].username
// in the permissions.source_type directory, and that a PrivX connection for another user with the same username is refused.
func TestAuthMiddleware_SPIFFEUserMustBeTheSameForToolsAndConnector(t *testing.T) {
	// The same username exists in two directories.
	directory := []rolestore.User{
		{ID: "local-id", Principal: "svc-mcp", SourceType: "LOCAL"},
		{ID: "ad-id", Principal: "svc-mcp", SourceType: "AD"},
	}

	tests := []struct {
		name            string
		sourceType      string
		connectorUserID string
		wantAllowed     bool
	}{
		{"same user", "LOCAL", "local-id", true},
		{"connector is the user in another directory", "LOCAL", "ad-id", false},
		{"other directory selected", "AD", "ad-id", true},
		{"no user in the directory", "MICROSOFTGRAPH", "local-id", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims := spiffeauth.NewIdentity("svc-mcp").Claims(spiffeid.RequireFromString("spiffe://demo/mcp-proxy"))

			api := &stubPermissionUserAPI{
				searchUsersResult: directory,
				resolveByID: map[string]*rolestore.User{
					"local-id": {Permissions: []string{"hosts-view"}},
					"ad-id":    {Permissions: []string{"hosts-view"}},
				},
			}
			pe := &PermissionEngine{userAPI: api, sourceType: tt.sourceType}

			fake := testconn.New(t)
			fake.Handle("GET", "/role-store/api/v1/users/current", func(any) (any, error) {
				return map[string]any{"id": tt.connectorUserID, "principal": "svc-mcp"}, nil
			})

			reg := registry.NewRegistry()
			reg.Register(registry.Tool{
				Name:                "host-list",
				RequiredPermissions: []string{"hosts-view"},
				InputSchema:         map[string]any{"type": "object"},
				Handler: func(context.Context, map[string]any) (*registry.ToolResult, error) {
					return &registry.ToolResult{Content: []registry.ContentBlock{{Type: "text", Text: "ok"}}}, nil
				},
			})

			core := NewCore(
				config.ServerConfig{Name: "test"},
				stubAuth{authCtx: &auth.AuthContext{Username: "svc-mcp", Connector: fake}},
				reg,
				pe,
				stubClaimsSource{claims: claims},
			)

			ran := false
			handler := core.authMiddleware(func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				ran = true

				return okCallResult(), nil
			})

			result, err := handler(context.Background(), testCallRequest("host-list"))
			if err != nil {
				t.Fatalf("middleware error = %v", err)
			}

			if ran != tt.wantAllowed || result == nil || result.IsError == tt.wantAllowed {
				t.Fatalf("handler ran = %v, result = %#v, want allowed = %v", ran, result, tt.wantAllowed)
			}
		})
	}
}
