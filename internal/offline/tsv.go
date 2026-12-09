package offline

import (
	"fmt"
	"strings"
	"unicode/utf16"
)

// tsvTable is a parsed tab-separated export: the header captions plus the data
// rows. Ragged rows are tolerated (short rows are treated as having empty
// trailing cells) because X-Ways omits trailing tabs for empty cells.
type tsvTable struct {
	headers []string
	rows    [][]string
}

// decodeText converts raw export bytes to a UTF-8 string, honoring the byte
// order marks X-Ways emits. X-Ways commonly exports UTF-16LE with a BOM; UTF-8
// and UTF-16BE are also handled so imports do not depend on the export codepage.
func decodeText(raw []byte) string {
	switch {
	case len(raw) >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF:
		return string(raw[3:])
	case len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE:
		return decodeUTF16(raw[2:], false)
	case len(raw) >= 2 && raw[0] == 0xFE && raw[1] == 0xFF:
		return decodeUTF16(raw[2:], true)
	default:
		return string(raw)
	}
}

func decodeUTF16(b []byte, bigEndian bool) string {
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	u := make([]uint16, len(b)/2)
	for i := 0; i < len(u); i++ {
		if bigEndian {
			u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		} else {
			u[i] = uint16(b[2*i+1])<<8 | uint16(b[2*i])
		}
	}
	return string(utf16.Decode(u))
}

// parseTSV parses raw export bytes into a tsvTable. It fails when the input has
// no header row, which prevents a silently-empty import from an unreadable file.
func parseTSV(raw []byte) (*tsvTable, error) {
	text := decodeText(raw)
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	lines := strings.Split(text, "\n")

	// Drop a trailing empty line produced by a final newline.
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return nil, fmt.Errorf("export is empty (no header row)")
	}

	t := &tsvTable{headers: strings.Split(lines[0], "\t")}
	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		t.rows = append(t.rows, strings.Split(line, "\t"))
	}
	return t, nil
}

// cell returns the value at column index idx for a row, or "" when the row is
// shorter than idx (a trailing empty cell X-Ways omitted). idx < 0 means the
// field was not present in the mapping and yields "".
func cell(row []string, idx int) string {
	if idx < 0 || idx >= len(row) {
		return ""
	}
	return strings.TrimSpace(row[idx])
}

// exportKind classifies a parsed table by its distinctive columns. Search-hit
// exports are identified by a search-term column, directory-browser exports by
// the item identity columns, and event exports by an event timestamp column.
// A table matching none is reported as unknown so the caller can surface it
// rather than silently ignore an intended export.
type exportKind int

const (
	kindUnknown exportKind = iota
	kindDirBrowser
	kindEvents
	kindHits
)

func (t *tsvTable) classify() exportKind {
	if m := mapHeaders(t.headers, hitAliases); hasAll(m, fSearchTerm) {
		return kindHits
	}
	if m := mapHeaders(t.headers, dirBrowserAliases); hasAll(m, fItemID, fName) {
		return kindDirBrowser
	}
	if m := mapHeaders(t.headers, eventAliases); hasAll(m, fEventTime) {
		return kindEvents
	}
	return kindUnknown
}

func hasAll(m map[string]int, fields ...string) bool {
	for _, f := range fields {
		if _, ok := m[f]; !ok {
			return false
		}
	}
	return true
}
