package offline

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/fsykes87/xwf-mcp/internal/backend"
	"github.com/fsykes87/xwf-mcp/internal/policy"
)

// contentUnavailableError reports that an item exists but no exported file was
// mapped for it, distinct from the case having no files root at all.
type contentUnavailableError struct {
	evObjID, itemID int64
}

func (e *contentUnavailableError) Error() string {
	return fmt.Sprintf("no exported file is mapped for item %d in evidence object %d", e.itemID, e.evObjID)
}

func (e *contentUnavailableError) Hint() string {
	return "This item was imported without an exported-files mapping. Re-import with --files, or use the live backend."
}

// pathTraversalError reports an exported-file path that escapes the files root.
type pathTraversalError struct{ rel string }

func (e *pathTraversalError) Error() string {
	return fmt.Sprintf("exported-file path %q escapes the configured files root", e.rel)
}

func (e *pathTraversalError) Hint() string {
	return "The case database may be corrupt or hostile; exported-file paths must stay within the --files root."
}

// ReadItem reads a bounded window of an item's content from the exported-files
// root. Offline reads are only possible when the case was imported with a files
// root; otherwise a structured error directs the caller to the live backend.
//
// The offset/length are validated by the policy layer before this call, but the
// backend independently re-clamps the length so no code path can exceed the cap.
func (s *Store) ReadItem(ctx context.Context, evObjID, itemID, offset, length int64) (backend.ReadResult, error) {
	if s.filesRoot == "" {
		// The item might not even exist, but the actionable problem is the
		// missing files root; surface that first.
		return backend.ReadResult{}, &backend.FilesRootUnavailableError{}
	}
	if err := policy.ValidateOffset(offset); err != nil {
		return backend.ReadResult{}, err
	}
	length, err := policy.ValidateReadLength(length)
	if err != nil {
		return backend.ReadResult{}, err
	}

	var relPath string
	err = s.db.QueryRowContext(ctx, `SELECT rel_path FROM items WHERE ev_obj_id=? AND item_id=?`,
		evObjID, itemID).Scan(&relPath)
	if err == sql.ErrNoRows {
		return backend.ReadResult{}, s.notFound(ctx, evObjID, itemID)
	}
	if err != nil {
		return backend.ReadResult{}, err
	}
	if strings.TrimSpace(relPath) == "" {
		return backend.ReadResult{}, &contentUnavailableError{evObjID: evObjID, itemID: itemID}
	}

	full, err := safeJoin(s.filesRoot, relPath)
	if err != nil {
		return backend.ReadResult{}, err
	}

	f, err := os.Open(full)
	if err != nil {
		return backend.ReadResult{}, &contentUnavailableError{evObjID: evObjID, itemID: itemID}
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return backend.ReadResult{}, err
	}
	totalSize := info.Size()
	if offset >= totalSize {
		return backend.ReadResult{}, &backend.OffsetPastEOFError{TotalSize: totalSize}
	}

	if offset+length > totalSize {
		length = totalSize - offset
	}
	buf := make([]byte, length)
	n, err := readFullAt(f, buf, offset)
	if err != nil {
		return backend.ReadResult{}, err
	}
	buf = buf[:n]

	return backend.ReadResult{
		Bytes:     buf,
		TotalSize: totalSize,
		Truncated: offset+int64(n) < totalSize,
	}, nil
}

// safeJoin resolves an exported-file relative path against the files root and
// guarantees the result stays within it. Evidence-derived paths are untrusted:
// rather than silently clamping a hostile path (which could map one item's read
// to a different file), an absolute, drive-rooted, leading-separator, or
// ".."-containing path is rejected outright. A final containment check on the
// resolved path guards against any residual escape.
func safeJoin(root, rel string) (string, error) {
	orig := strings.TrimSpace(rel)
	if strings.HasPrefix(orig, "/") || strings.HasPrefix(orig, `\`) {
		return "", &pathTraversalError{rel: orig}
	}
	if len(orig) >= 2 && orig[1] == ':' { // drive-letter absolute, e.g. C:\
		return "", &pathTraversalError{rel: orig}
	}
	if filepath.IsAbs(orig) {
		return "", &pathTraversalError{rel: orig}
	}
	for _, part := range strings.FieldsFunc(orig, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == ".." {
			return "", &pathTraversalError{rel: orig}
		}
	}

	normalized := strings.ReplaceAll(orig, "\\", string(filepath.Separator))
	normalized = strings.ReplaceAll(normalized, "/", string(filepath.Separator))
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	joined := filepath.Join(absRoot, normalized)
	relCheck, err := filepath.Rel(absRoot, joined)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", &pathTraversalError{rel: orig}
	}
	return joined, nil
}

// readFullAt reads len(buf) bytes starting at offset, tolerating short reads by
// looping until the buffer is filled or EOF is reached.
func readFullAt(f *os.File, buf []byte, offset int64) (int, error) {
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return 0, err
	}
	n, err := io.ReadFull(f, buf)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return n, nil
	}
	return n, err
}

// Ensure Store satisfies the Backend contract at compile time.
var _ backend.Backend = (*Store)(nil)
