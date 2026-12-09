package offline

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// ImportOptions configures an offline case import.
type ImportOptions struct {
	// CaseDir holds the X-Ways TSV exports.
	CaseDir string
	// DBPath is the SQLite output; defaults to <CaseDir>/case.sqlite.
	DBPath string
	// FilesRoot, when set, is the directory of exported/recovered files that
	// enables offline content reads. Its absence disables ReadItem.
	FilesRoot string
	// TZ is the case display timezone as "UTC" or a fixed offset "+HH:MM".
	// Required when any export carries timestamps.
	TZ string
	// CaseName and Examiner override or supply case metadata that the TSV
	// exports do not themselves contain.
	CaseName string
	Examiner string
	// Now supplies the import timestamp; injected for deterministic tests.
	Now time.Time
}

// ImportStats summarizes what an import wrote.
type ImportStats struct {
	EvidenceObjects int
	Items           int
	ReportTables    int
	Events          int
	SearchHits      int
	DBPath          string
}

// MissingHeadersError reports a required-column mapping failure. It lists what
// was required, what the alias table recognizes, and the headers actually seen,
// so the analyst can correct the export or extend the alias table.
type MissingHeadersError struct {
	File       string
	Kind       string
	Missing    []string
	Recognized []string
	Found      []string
}

func (e *MissingHeadersError) Error() string {
	return fmt.Sprintf(
		"%s export %q is missing required fields %v\nrecognized mappings: %v\nheaders actually found: %v",
		e.Kind, e.File, e.Missing, e.Recognized, e.Found,
	)
}

// Import reads the TSV exports in opts.CaseDir and builds a case.sqlite. It
// returns an error without leaving a partial database committed: all inserts
// run inside a single transaction.
func Import(opts ImportOptions) (ImportStats, error) {
	var stats ImportStats
	if opts.CaseDir == "" {
		return stats, errors.New("import: case directory is required")
	}
	if opts.DBPath == "" {
		opts.DBPath = filepath.Join(opts.CaseDir, "case.sqlite")
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}

	var loc *time.Location
	if opts.TZ != "" {
		var err error
		if loc, err = parseDisplayTZ(opts.TZ); err != nil {
			return stats, fmt.Errorf("import: %w", err)
		}
	}

	files, err := classifyCaseDir(opts.CaseDir)
	if err != nil {
		return stats, err
	}
	if len(files[kindDirBrowser]) == 0 {
		return stats, fmt.Errorf("import: no directory-browser export found in %q (need a TSV with item and name columns)", opts.CaseDir)
	}

	// Recreate the database from scratch so a re-import is deterministic.
	if err := os.Remove(opts.DBPath); err != nil && !os.IsNotExist(err) {
		return stats, fmt.Errorf("import: removing existing %q: %w", opts.DBPath, err)
	}
	db, err := sql.Open("sqlite", opts.DBPath)
	if err != nil {
		return stats, fmt.Errorf("import: opening database: %w", err)
	}
	defer db.Close()
	if _, err := db.Exec(schemaSQL); err != nil {
		return stats, fmt.Errorf("import: creating schema: %w", err)
	}

	tx, err := db.Begin()
	if err != nil {
		return stats, fmt.Errorf("import: begin: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	tableIDs := map[string]int64{}
	for _, path := range files[kindDirBrowser] {
		if err := importDirBrowser(tx, path, loc, tableIDs, &stats); err != nil {
			return stats, err
		}
	}
	for _, path := range files[kindEvents] {
		if err := importEvents(tx, path, loc, &stats); err != nil {
			return stats, err
		}
	}
	for _, path := range files[kindHits] {
		if err := importHits(tx, path, &stats); err != nil {
			return stats, err
		}
	}
	stats.ReportTables = len(tableIDs)

	tzMeta := opts.TZ
	if tzMeta == "" {
		tzMeta = "none (no timestamps imported)"
	}
	meta := map[string]string{
		metaCaseName:   defaultString(opts.CaseName, filepath.Base(filepath.Clean(opts.CaseDir))),
		metaExaminer:   opts.Examiner,
		metaTZOffset:   tzMeta,
		metaImportedAt: opts.Now.UTC().Format(time.RFC3339),
		metaFilesRoot:  opts.FilesRoot,
		metaSchemaVer:  schemaVersion,
	}
	for k, v := range meta {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)`, k, v); err != nil {
			return stats, fmt.Errorf("import: writing meta %q: %w", k, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return stats, fmt.Errorf("import: commit: %w", err)
	}
	committed = true
	stats.DBPath = opts.DBPath
	return stats, nil
}

// classifyCaseDir scans the case directory and groups export files by kind.
// Only text-like files are considered; unclassified text files are reported to
// stderr-free callers via the returned map's absence rather than failing, but a
// missing directory-browser export is fatal (handled by the caller).
func classifyCaseDir(dir string) (map[exportKind][]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("import: reading case directory: %w", err)
	}
	out := map[exportKind][]string{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".txt" && ext != ".tsv" && ext != ".csv" && ext != ".tab" {
			continue
		}
		path := filepath.Join(dir, e.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("import: reading %q: %w", path, err)
		}
		table, err := parseTSV(raw)
		if err != nil {
			continue
		}
		kind := table.classify()
		if kind == kindUnknown {
			continue
		}
		out[kind] = append(out[kind], path)
	}
	// Deterministic order so re-imports assign identical sequence numbers.
	for _, paths := range out {
		sort.Strings(paths)
	}
	return out, nil
}

func importDirBrowser(tx *sql.Tx, path string, loc *time.Location, tableIDs map[string]int64, stats *ImportStats) error {
	table, err := readTable(path)
	if err != nil {
		return err
	}
	m := mapHeaders(table.headers, dirBrowserAliases)
	if missing := missingFields(m, requiredDirBrowser); len(missing) > 0 {
		return &MissingHeadersError{
			File: filepath.Base(path), Kind: "directory-browser",
			Missing: missing, Recognized: recognizedKeys(m), Found: table.headers,
		}
	}

	evObjSeen := map[int64]bool{}
	for _, row := range table.rows {
		evObjID, err := parseInt64(cell(row, m[fEvObjID]))
		if err != nil {
			return fmt.Errorf("%s: evidence object id %q: %w", filepath.Base(path), cell(row, m[fEvObjID]), err)
		}
		itemID, err := parseInt64(cell(row, colIdx(m, fItemID)))
		if err != nil {
			return fmt.Errorf("%s: item id %q: %w", filepath.Base(path), cell(row, m[fItemID]), err)
		}
		parentID := int64(-1)
		if idx, ok := m[fParentID]; ok {
			if v := cell(row, idx); v != "" {
				if parentID, err = parseInt64(v); err != nil {
					return fmt.Errorf("%s: parent id %q: %w", filepath.Base(path), v, err)
				}
			}
		}
		if !evObjSeen[evObjID] {
			evObjSeen[evObjID] = true
			if err := ensureEvidenceObject(tx, evObjID); err != nil {
				return err
			}
		}

		created, err := tsValue(cell(row, colIdx(m, fCreated)), loc)
		if err != nil {
			return fmt.Errorf("%s item %d created: %w", filepath.Base(path), itemID, err)
		}
		modified, err := tsValue(cell(row, colIdx(m, fModified)), loc)
		if err != nil {
			return fmt.Errorf("%s item %d modified: %w", filepath.Base(path), itemID, err)
		}
		accessed, err := tsValue(cell(row, colIdx(m, fAccessed)), loc)
		if err != nil {
			return fmt.Errorf("%s item %d accessed: %w", filepath.Base(path), itemID, err)
		}
		recChanged, err := tsValue(cell(row, colIdx(m, fRecordChanged)), loc)
		if err != nil {
			return fmt.Errorf("%s item %d record-changed: %w", filepath.Base(path), itemID, err)
		}
		deleted, err := parseDeleted(cell(row, colIdx(m, fDeleted)))
		if err != nil {
			return fmt.Errorf("%s item %d: %w", filepath.Base(path), itemID, err)
		}
		size, err := parseInt64(cell(row, colIdx(m, fSize)))
		if err != nil {
			return fmt.Errorf("%s item %d size: %w", filepath.Base(path), itemID, err)
		}

		_, err = tx.Exec(`
INSERT OR REPLACE INTO items
(ev_obj_id,item_id,parent_id,full_path,name,size,type,type_category,
 created,modified,accessed,record_changed,deleted,md5,sha1,sha256,comment,rel_path)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			evObjID, itemID, parentID,
			cell(row, colIdx(m, fPath)), cell(row, colIdx(m, fName)), size,
			cell(row, colIdx(m, fType)), cell(row, colIdx(m, fCategory)),
			created, modified, accessed, recChanged,
			boolToInt(deleted),
			normalizeHash(cell(row, colIdx(m, fMD5))),
			normalizeHash(cell(row, colIdx(m, fSHA1))),
			normalizeHash(cell(row, colIdx(m, fSHA256))),
			cell(row, colIdx(m, fComment)),
			cell(row, colIdx(m, fRelPath)),
		)
		if err != nil {
			return fmt.Errorf("%s: inserting item %d: %w", filepath.Base(path), itemID, err)
		}
		stats.Items++

		for _, name := range splitReportTables(cell(row, colIdx(m, fReportTables))) {
			tid, err := ensureReportTable(tx, name, tableIDs)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(
				`INSERT OR IGNORE INTO item_report_tables(table_id,ev_obj_id,item_id) VALUES(?,?,?)`,
				tid, evObjID, itemID); err != nil {
				return fmt.Errorf("%s: linking report table %q: %w", filepath.Base(path), name, err)
			}
		}
	}
	stats.EvidenceObjects = len(evObjSeen)
	return nil
}

func importEvents(tx *sql.Tx, path string, loc *time.Location, stats *ImportStats) error {
	table, err := readTable(path)
	if err != nil {
		return err
	}
	m := mapHeaders(table.headers, eventAliases)
	if missing := missingFields(m, requiredEvents); len(missing) > 0 {
		return &MissingHeadersError{
			File: filepath.Base(path), Kind: "event-list",
			Missing: missing, Recognized: recognizedKeys(m), Found: table.headers,
		}
	}
	for _, row := range table.rows {
		evObjID, err := parseInt64(cell(row, m[fEvObjID]))
		if err != nil {
			return fmt.Errorf("%s: evidence object id: %w", filepath.Base(path), err)
		}
		itemID := int64(-1)
		if idx, ok := m[fItemID]; ok {
			if v := cell(row, idx); v != "" {
				if itemID, err = parseInt64(v); err != nil {
					return fmt.Errorf("%s: item id: %w", filepath.Base(path), err)
				}
			}
		}
		ts, err := tsValue(cell(row, m[fEventTime]), loc)
		if err != nil {
			return fmt.Errorf("%s: event time: %w", filepath.Base(path), err)
		}
		if _, err := tx.Exec(
			`INSERT INTO events(ev_obj_id,item_id,ts,type,source,detail) VALUES(?,?,?,?,?,?)`,
			evObjID, itemID, ts,
			cell(row, colIdx(m, fEventType)), cell(row, colIdx(m, fEventSource)), cell(row, colIdx(m, fEventDetail)),
		); err != nil {
			return fmt.Errorf("%s: inserting event: %w", filepath.Base(path), err)
		}
		stats.Events++
	}
	return nil
}

func importHits(tx *sql.Tx, path string, stats *ImportStats) error {
	table, err := readTable(path)
	if err != nil {
		return err
	}
	m := mapHeaders(table.headers, hitAliases)
	if missing := missingFields(m, requiredHits); len(missing) > 0 {
		return &MissingHeadersError{
			File: filepath.Base(path), Kind: "search-hit",
			Missing: missing, Recognized: recognizedKeys(m), Found: table.headers,
		}
	}
	for _, row := range table.rows {
		evObjID, err := parseInt64(cell(row, m[fEvObjID]))
		if err != nil {
			return fmt.Errorf("%s: evidence object id: %w", filepath.Base(path), err)
		}
		itemID := int64(-1)
		if idx, ok := m[fItemID]; ok {
			if v := cell(row, idx); v != "" {
				if itemID, err = parseInt64(v); err != nil {
					return fmt.Errorf("%s: item id: %w", filepath.Base(path), err)
				}
			}
		}
		offset, err := parseInt64(cell(row, colIdx(m, fHitOffset)))
		if err != nil {
			return fmt.Errorf("%s: hit offset: %w", filepath.Base(path), err)
		}
		if _, err := tx.Exec(
			`INSERT INTO search_hits(ev_obj_id,item_id,search_term,full_path,ofs,preview) VALUES(?,?,?,?,?,?)`,
			evObjID, itemID, cell(row, m[fSearchTerm]), cell(row, colIdx(m, fPath)), offset, cell(row, colIdx(m, fHitPreview)),
		); err != nil {
			return fmt.Errorf("%s: inserting search hit: %w", filepath.Base(path), err)
		}
		stats.SearchHits++
	}
	return nil
}

func readTable(path string) (*tsvTable, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("import: reading %q: %w", path, err)
	}
	table, err := parseTSV(raw)
	if err != nil {
		return nil, fmt.Errorf("import: parsing %q: %w", path, err)
	}
	return table, nil
}

func ensureEvidenceObject(tx *sql.Tx, id int64) error {
	_, err := tx.Exec(
		`INSERT OR IGNORE INTO evidence_objects(id,name) VALUES(?,?)`,
		id, fmt.Sprintf("Evidence object %d", id))
	return err
}

func ensureReportTable(tx *sql.Tx, name string, cache map[string]int64) (int64, error) {
	if id, ok := cache[name]; ok {
		return id, nil
	}
	res, err := tx.Exec(`INSERT INTO report_tables(name) VALUES(?)`, name)
	if err != nil {
		return 0, fmt.Errorf("import: inserting report table %q: %w", name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	cache[name] = id
	return id, nil
}

// colIdx returns the column index for a field or -1 when the field was not
// mapped, so cell() yields an empty value for optional columns.
func colIdx(m map[string]int, field string) int {
	if idx, ok := m[field]; ok {
		return idx
	}
	return -1
}

func recognizedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// tsValue parses a display-timezone timestamp cell into a value suitable for a
// nullable INTEGER column: nil when the cell is empty, the UTC Unix second
// otherwise. It is used for every timestamp column so "absent" and "epoch zero"
// stay distinct.
func tsValue(s string, loc *time.Location) (any, error) {
	v, ok, err := parseTimestamp(s, loc)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	return v, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func defaultString(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
