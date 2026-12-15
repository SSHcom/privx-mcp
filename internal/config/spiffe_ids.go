package config

import (
	"fmt"

	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/pmsshintegration/privx-mcp/internal/service/spiffe"
)

// parseSPIFFEIDs parses spiffe.allowed_ids. Each entry must be a workload ID with a path, and may appear only once.
// Blank entries are rejected. An empty input gives an empty result; spiffe mode rejects that in validate.
func parseSPIFFEIDs(field string, items []string) ([]spiffeid.ID, error) {
	trimmed, err := trimList(field, items)
	if err != nil {
		return nil, err
	}

	ids := make([]spiffeid.ID, 0, len(trimmed))
	seen := make(map[spiffeid.ID]struct{}, len(trimmed))

	for _, item := range trimmed {
		id, err := spiffe.ParseWorkloadID(field, item)
		if err != nil {
			return nil, err
		}

		if _, dup := seen[id]; dup {
			return nil, fmt.Errorf("%s: %q is listed more than once", field, item)
		}

		seen[id] = struct{}{}
		ids = append(ids, id)
	}

	return ids, nil
}
