// Package audit provides an append-only JSONL audit log: one record per MCP
// tool call. The log is a forensic artifact, so appends are flushed and the
// failure policy is fail-closed (see Log).
package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Record is one audit entry. It deliberately omits the live-session
// authentication token and any raw evidence bytes/text; only metadata about the
// call is recorded. Arguments holds the tool's validated input, which by
// construction never contains a token.
type Record struct {
	Time          string `json:"time"`
	Tool          string `json:"tool"`
	Arguments     any    `json:"arguments,omitempty"`
	Backend       string `json:"backend"`
	EvObjID       *int64 `json:"ev_obj_id,omitempty"`
	ItemID        *int64 `json:"item_id,omitempty"`
	BytesReturned int    `json:"bytes_returned"`
	DurationMS    int64  `json:"duration_ms"`
	Error         string `json:"error,omitempty"`
}

// Logger is a concurrency-safe append-only JSONL writer.
type Logger struct {
	mu   sync.Mutex
	f    *os.File
	path string
	now  func() time.Time
}

// Open opens (creating parent directories and the file if needed) the audit log
// for appending.
func Open(path string) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("audit: creating log directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: opening log: %w", err)
	}
	return &Logger{f: f, path: path, now: time.Now}, nil
}

// Path returns the audit log path, which is printed at startup and surfaced by
// xwf_backend_status.
func (l *Logger) Path() string { return l.path }

// Log appends one record as a single JSON line and flushes it to the OS.
//
// Failure policy: fail-closed. A returned error is propagated by the server so
// the tool call fails rather than completing without a durable audit record —
// losing a forensic audit entry silently is unacceptable for this tool. The
// Time field is stamped here if the caller left it empty.
func (l *Logger) Log(r Record) error {
	if r.Time == "" {
		r.Time = l.now().UTC().Format(time.RFC3339Nano)
	}
	line, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("audit: marshaling record: %w", err)
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.f.Write(line); err != nil {
		return fmt.Errorf("audit: appending record: %w", err)
	}
	if err := l.f.Sync(); err != nil {
		return fmt.Errorf("audit: flushing record: %w", err)
	}
	return nil
}

// Close closes the underlying file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}
