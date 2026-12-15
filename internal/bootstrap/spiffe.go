package bootstrap

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/pmsshintegration/privx-mcp/internal/config"
	"github.com/pmsshintegration/privx-mcp/internal/service/logging"
	"github.com/pmsshintegration/privx-mcp/internal/service/spiffe"
)

// startSPIFFE gets the server's X.509-SVID from the local SPIRE Agent. The returned source keeps it rotated until closed.
// It fails when the agent gives no SVID within spiffe.svid_timeout_seconds, for example when the agent is not running or
// no registration entry matches this process, and the server then exits.
func startSPIFFE(cfg *config.Config) (*spiffe.Source, error) {
	source, err := spiffe.NewSource(context.Background(), cfg.SPIFFE.Config)
	if err != nil {
		return nil, err
	}

	logging.Info("SPIFFE workload identity ready",
		"spiffe_id", source.ID().String(),
		"socket_path", cfg.SPIFFE.SocketPath,
		"allowed_ids", allowedIDStrings(cfg),
		"privx_username", cfg.SPIFFE.Username,
		"source_type", cfg.Permissions.SourceType,
	)

	return source, nil
}

// useSPIFFETLS makes the server require a client X.509-SVID with one of spiffe.allowed_ids, and present its own SVID.
// net/http logs failed handshakes through ErrorLog; they go to the server log at warn level, so refused clients show.
func useSPIFFETLS(server *http.Server, source *spiffe.Source, cfg *config.Config) {
	server.TLSConfig = source.ServerTLSConfig(cfg.SPIFFE.AllowedIDs)
	server.ErrorLog = slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn)
}

func allowedIDStrings(cfg *config.Config) []string {
	ids := make([]string, 0, len(cfg.SPIFFE.AllowedIDs))
	for _, id := range cfg.SPIFFE.AllowedIDs {
		ids = append(ids, id.String())
	}

	return ids
}
