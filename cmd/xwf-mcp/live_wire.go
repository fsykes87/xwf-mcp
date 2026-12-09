package main

import (
	"github.com/fsykes87/xwf-mcp/internal/backend"
	"github.com/fsykes87/xwf-mcp/internal/live"
)

// openLiveBackend connects to a running X-Tension session over its named pipe.
// sessionPath may be empty to use the default per-user session file location.
func openLiveBackend(sessionPath string) (backend.Backend, string, error) {
	client, err := live.Connect(sessionPath)
	if err != nil {
		return nil, "", err
	}
	return client, "live", nil
}
