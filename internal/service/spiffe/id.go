package spiffe

import (
	"fmt"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// ParseWorkloadID parses raw as the SPIFFE ID of a workload. It must have a path: a bare trust domain such as
// spiffe://demo names no workload. field is the config field used in error messages.
func ParseWorkloadID(field, raw string) (spiffeid.ID, error) {
	id, err := spiffeid.FromString(raw)
	if err != nil {
		return spiffeid.ID{}, fmt.Errorf("%s: %q is not a SPIFFE ID: %w", field, raw, err)
	}

	if id.Path() == "" {
		return spiffeid.ID{}, fmt.Errorf("%s: %q has no path; a bare trust domain is not a workload ID", field, raw)
	}

	return id, nil
}
