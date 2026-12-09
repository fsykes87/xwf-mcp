// Package live implements the read-only backend that talks to an X-Tension
// bridge hosted inside X-Ways over an authenticated per-process named pipe.
//
// This package contains only the client side: the protocol, request/response
// correlation, authentication, and single reconnect. The transport is
// injectable so the protocol is testable without X-Ways or a real named pipe
// (see client_test.go). The pipe/session are created by the X-Tension DLL under
// xtension/.
package live

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Session mirrors the session.json the X-Tension writes. The token authenticates
// every request; it is read here but never logged.
type Session struct {
	PipeName  string    `json:"pipe_name"`
	Token     string    `json:"token"`
	PID       int       `json:"pid"`
	StartTime time.Time `json:"session_start_time"`
	CaseName  string    `json:"case_name"`
}

// DefaultSessionPath is %LOCALAPPDATA%\xwf-mcp\session.json — the exact location
// the X-Tension writes to. On Windows os.UserConfigDir() returns %APPDATA%
// (Roaming), which is the WRONG directory, so LOCALAPPDATA is read directly;
// os.UserCacheDir() (Local) is the cross-platform fallback.
func DefaultSessionPath() string {
	if local := os.Getenv("LOCALAPPDATA"); local != "" {
		return filepath.Join(local, "xwf-mcp", "session.json")
	}
	if dir, err := os.UserCacheDir(); err == nil && dir != "" {
		return filepath.Join(dir, "xwf-mcp", "session.json")
	}
	return filepath.Join(".", "xwf-mcp", "session.json")
}

// loadSession reads and validates a session file. Missing required metadata is
// an error so the client never connects to an underspecified session.
func loadSession(path string) (Session, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Session{}, fmt.Errorf("live: reading session file %q: %w", path, err)
	}
	var s Session
	if err := json.Unmarshal(raw, &s); err != nil {
		return Session{}, fmt.Errorf("live: parsing session file %q: %w", path, err)
	}
	if s.PipeName == "" {
		return Session{}, fmt.Errorf("live: session file %q has no pipe name", path)
	}
	if s.Token == "" {
		return Session{}, fmt.Errorf("live: session file %q has no token", path)
	}
	return s, nil
}
