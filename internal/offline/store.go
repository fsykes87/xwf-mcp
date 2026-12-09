package offline

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/fsykes87/xwf-mcp/internal/backend"
	"github.com/fsykes87/xwf-mcp/internal/policy"
	_ "modernc.org/sqlite"
)

// Store is the offline backend backed by a case.sqlite built by Import. It is
// strictly read-only: it opens the database and issues only SELECT statements.
type Store struct {
	db        *sql.DB
	filesRoot string
}

// Open opens an existing case database read-only. It verifies the schema
// version so a database from an incompatible importer is rejected rather than
// mis-queried.
func Open(dbPath string) (*Store, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("offline: opening %q: %w", dbPath, err)
	}
	// Pin to a single connection and mark it query-only so every statement on
	// this store is structurally prevented from writing — read-only is enforced
	// by the connection, not merely by which statements the code happens to run.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA query_only = ON`); err != nil {
		db.Close()
		return nil, fmt.Errorf("offline: enabling read-only mode: %w", err)
	}
	s := &Store{db: db}
	ver, err := s.metaValue(context.Background(), metaSchemaVer)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("offline: reading schema version (is %q a case.sqlite?): %w", dbPath, err)
	}
	if ver != schemaVersion {
		db.Close()
		return nil, fmt.Errorf("offline: case database schema version %q, this build expects %q; re-import the case", ver, schemaVersion)
	}
	s.filesRoot, _ = s.metaValue(context.Background(), metaFilesRoot)
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) metaValue(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key=?`, key).Scan(&v)
	if err != nil {
		return "", err
	}
	return v, nil
}

func (s *Store) Case(ctx context.Context) (backend.CaseInfo, error) {
	name, _ := s.metaValue(ctx, metaCaseName)
	examiner, _ := s.metaValue(ctx, metaExaminer)
	return backend.CaseInfo{Name: name, Examiner: examiner, Backend: "offline"}, nil
}

func (s *Store) EvidenceObjects(ctx context.Context) ([]backend.EvidenceObject, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,name,size,filesystem,md5,sha1,sha256,volume_info FROM evidence_objects ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []backend.EvidenceObject
	for rows.Next() {
		var e backend.EvidenceObject
		if err := rows.Scan(&e.ID, &e.Name, &e.Size, &e.FileSystem, &e.MD5, &e.SHA1, &e.SHA256, &e.VolumeInfo); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) Status(ctx context.Context) (backend.Status, error) {
	// Connection/token fields do not apply offline; consistent sentinels are
	// documented in the README. AuditLogPath is filled by the server layer.
	return backend.Status{
		Backend:         "offline",
		ConnectionState: "not applicable (offline)",
		TokenAge:        "not applicable (offline)",
	}, nil
}

// itemColumns is the fixed projection used everywhere an Item is scanned.
const itemColumns = `ev_obj_id,item_id,parent_id,full_path,name,size,type,type_category,
 created,modified,accessed,record_changed,deleted,md5,sha1,sha256,comment`

func (s *Store) scanItems(ctx context.Context, query string, args []any, limit int) (backend.ItemPage, error) {
	// Fetch one extra row to detect whether a further page exists.
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return backend.ItemPage{}, err
	}
	defer rows.Close()

	var items []backend.Item
	for rows.Next() {
		it, err := scanItem(rows)
		if err != nil {
			return backend.ItemPage{}, err
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return backend.ItemPage{}, err
	}

	page := backend.ItemPage{}
	if len(items) > limit {
		last := items[limit-1]
		page.NextCursor = policy.EncodeCursor(policy.Cursor{LastEvObjID: last.EvObjID, LastItemID: last.ItemID})
		items = items[:limit]
	}
	if err := s.attachReportTables(ctx, items); err != nil {
		return backend.ItemPage{}, err
	}
	page.Items = items
	return page, nil
}

func scanItem(rows *sql.Rows) (backend.Item, error) {
	var it backend.Item
	var created, modified, accessed, recChanged sql.NullInt64
	var deleted int
	if err := rows.Scan(
		&it.EvObjID, &it.ItemID, new(int64), &it.FullPath, &it.Name, &it.Size,
		&it.Type, &it.TypeCategory, &created, &modified, &accessed, &recChanged,
		&deleted, &it.MD5, &it.SHA1, &it.SHA256, &it.Comment,
	); err != nil {
		return backend.Item{}, err
	}
	it.Created = unixToTime(created)
	it.Modified = unixToTime(modified)
	it.Accessed = unixToTime(accessed)
	it.RecordChanged = unixToTime(recChanged)
	it.Deleted = deleted != 0
	it.ReportTables = []string{}
	return it, nil
}

// attachReportTables fills the ReportTables slice for a page of items with one
// query rather than N, keeping listing cheap even at the 1000-row cap.
func (s *Store) attachReportTables(ctx context.Context, items []backend.Item) error {
	if len(items) == 0 {
		return nil
	}
	index := make(map[[2]int64]int, len(items))
	for i := range items {
		index[[2]int64{items[i].EvObjID, items[i].ItemID}] = i
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT irt.ev_obj_id, irt.item_id, rt.name
FROM item_report_tables irt
JOIN report_tables rt ON rt.id = irt.table_id
ORDER BY rt.name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var eo, it int64
		var name string
		if err := rows.Scan(&eo, &it, &name); err != nil {
			return err
		}
		if i, ok := index[[2]int64{eo, it}]; ok {
			items[i].ReportTables = append(items[i].ReportTables, name)
		}
	}
	return rows.Err()
}

func (s *Store) Items(ctx context.Context, q backend.ItemQuery) (backend.ItemPage, error) {
	limit, err := policy.ValidateLimit(q.Page.Limit)
	if err != nil {
		return backend.ItemPage{}, err
	}
	cur, err := policy.DecodeCursor(q.Page.Cursor)
	if err != nil {
		return backend.ItemPage{}, err
	}

	where := []string{keysetPredicate}
	args := []any{cur.LastEvObjID, cur.LastEvObjID, cur.LastItemID}
	appendItemFilters(&where, &args, q)

	sqlStr := fmt.Sprintf(
		`SELECT %s FROM items WHERE %s ORDER BY ev_obj_id, item_id LIMIT %d`,
		itemColumns, strings.Join(where, " AND "), limit+1)
	return s.scanItems(ctx, sqlStr, args, limit)
}

// keysetPredicate advances past the cursor's last (ev_obj_id,item_id) using a
// tuple comparison so paging never duplicates or skips a row under the fixed
// (ev_obj_id,item_id) ordering.
const keysetPredicate = `(ev_obj_id > ? OR (ev_obj_id = ? AND item_id > ?))`

func appendItemFilters(where *[]string, args *[]any, q backend.ItemQuery) {
	if q.EvObjID != nil {
		*where = append(*where, "ev_obj_id = ?")
		*args = append(*args, *q.EvObjID)
	}
	if q.PathPrefix != "" {
		*where = append(*where, `full_path LIKE ? ESCAPE '\'`)
		*args = append(*args, escapeLike(q.PathPrefix)+"%")
	}
	if q.NameGlob != "" {
		*where = append(*where, "name GLOB ?")
		*args = append(*args, q.NameGlob)
	}
	if q.TypeCategory != "" {
		*where = append(*where, "type_category = ? COLLATE NOCASE")
		*args = append(*args, q.TypeCategory)
	}
	if q.MinSize != nil {
		*where = append(*where, "size >= ?")
		*args = append(*args, *q.MinSize)
	}
	if q.MaxSize != nil {
		*where = append(*where, "size <= ?")
		*args = append(*args, *q.MaxSize)
	}
	if q.ModifiedFrom != nil {
		*where = append(*where, "modified IS NOT NULL AND modified >= ?")
		*args = append(*args, q.ModifiedFrom.UTC().Unix())
	}
	if q.ModifiedTo != nil {
		*where = append(*where, "modified IS NOT NULL AND modified <= ?")
		*args = append(*args, q.ModifiedTo.UTC().Unix())
	}
	if q.Deleted != nil {
		*where = append(*where, "deleted = ?")
		*args = append(*args, boolToInt(*q.Deleted))
	}
	if q.Hash != "" {
		h := normalizeHash(q.Hash)
		*where = append(*where, "(md5 = ? OR sha1 = ? OR sha256 = ?)")
		*args = append(*args, h, h, h)
	}
	if q.ReportTable != "" {
		*where = append(*where, `EXISTS (SELECT 1 FROM item_report_tables irt
 JOIN report_tables rt ON rt.id = irt.table_id
 WHERE irt.ev_obj_id = items.ev_obj_id AND irt.item_id = items.item_id
 AND rt.name = ? COLLATE NOCASE)`)
		*args = append(*args, q.ReportTable)
	}
}

func (s *Store) Item(ctx context.Context, evObjID, itemID int64) (backend.Item, error) {
	sqlStr := fmt.Sprintf(`SELECT %s FROM items WHERE ev_obj_id=? AND item_id=?`, itemColumns)
	rows, err := s.db.QueryContext(ctx, sqlStr, evObjID, itemID)
	if err != nil {
		return backend.Item{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return backend.Item{}, err
		}
		return backend.Item{}, s.notFound(ctx, evObjID, itemID)
	}
	it, err := scanItem(rows)
	if err != nil {
		return backend.Item{}, err
	}
	rows.Close()
	tables, err := s.itemTables(ctx, evObjID, itemID)
	if err != nil {
		return backend.Item{}, err
	}
	it.ReportTables = tables
	return it, nil
}

func (s *Store) itemTables(ctx context.Context, evObjID, itemID int64) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT rt.name FROM item_report_tables irt
JOIN report_tables rt ON rt.id = irt.table_id
WHERE irt.ev_obj_id=? AND irt.item_id=? ORDER BY rt.name`, evObjID, itemID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// notFound distinguishes an unknown item within a known evidence object from an
// unknown evidence object, so the error hint can guide the caller correctly.
func (s *Store) notFound(ctx context.Context, evObjID, itemID int64) error {
	var exists int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM evidence_objects WHERE id=?`, evObjID).Scan(&exists)
	if err == sql.ErrNoRows {
		return &backend.EvObjNotFoundError{EvObjID: evObjID}
	}
	if err != nil {
		return err
	}
	return &backend.ItemNotFoundError{EvObjID: evObjID, ItemID: itemID}
}

func (s *Store) Children(ctx context.Context, evObjID, parentID int64, page backend.Page) (backend.ItemPage, error) {
	limit, err := policy.ValidateLimit(page.Limit)
	if err != nil {
		return backend.ItemPage{}, err
	}
	cur, err := policy.DecodeCursor(page.Cursor)
	if err != nil {
		return backend.ItemPage{}, err
	}
	sqlStr := fmt.Sprintf(
		`SELECT %s FROM items WHERE ev_obj_id=? AND parent_id=? AND %s
 ORDER BY ev_obj_id, item_id LIMIT %d`,
		itemColumns, keysetPredicate, limit+1)
	args := []any{evObjID, parentID, cur.LastEvObjID, cur.LastEvObjID, cur.LastItemID}
	return s.scanItems(ctx, sqlStr, args, limit)
}

func (s *Store) ReportTables(ctx context.Context) ([]backend.ReportTable, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT rt.id, rt.name, COUNT(irt.item_id)
FROM report_tables rt
LEFT JOIN item_report_tables irt ON irt.table_id = rt.id
GROUP BY rt.id, rt.name ORDER BY rt.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []backend.ReportTable
	for rows.Next() {
		var t backend.ReportTable
		if err := rows.Scan(&t.ID, &t.Name, &t.ItemCount); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) ReportTableItems(ctx context.Context, tableID int64, page backend.Page) (backend.ItemPage, error) {
	limit, err := policy.ValidateLimit(page.Limit)
	if err != nil {
		return backend.ItemPage{}, err
	}
	cur, err := policy.DecodeCursor(page.Cursor)
	if err != nil {
		return backend.ItemPage{}, err
	}
	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM report_tables WHERE id=?`, tableID).Scan(&exists); err == sql.ErrNoRows {
		return backend.ItemPage{}, s.reportTableNotFound(ctx)
	} else if err != nil {
		return backend.ItemPage{}, err
	}
	sqlStr := fmt.Sprintf(`
SELECT %s FROM items
WHERE EXISTS (SELECT 1 FROM item_report_tables irt
  WHERE irt.table_id=? AND irt.ev_obj_id=items.ev_obj_id AND irt.item_id=items.item_id)
AND %s
ORDER BY ev_obj_id, item_id LIMIT %d`, itemColumns, keysetPredicate, limit+1)
	args := []any{tableID, cur.LastEvObjID, cur.LastEvObjID, cur.LastItemID}
	return s.scanItems(ctx, sqlStr, args, limit)
}

func (s *Store) reportTableNotFound(ctx context.Context) error {
	tables, err := s.ReportTables(ctx)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(tables))
	for _, t := range tables {
		names = append(names, t.Name)
	}
	return &backend.ReportTableNotFoundError{Existing: names}
}

func (s *Store) Events(ctx context.Context, q backend.EventQuery) (backend.EventPage, error) {
	limit, err := policy.ValidateLimit(q.Page.Limit)
	if err != nil {
		return backend.EventPage{}, err
	}
	cur, err := policy.DecodeCursor(q.Page.Cursor)
	if err != nil {
		return backend.EventPage{}, err
	}
	where := []string{"seq > ?"}
	args := []any{cur.LastRowID}
	if q.EvObjID != nil {
		where = append(where, "ev_obj_id = ?")
		args = append(args, *q.EvObjID)
	}
	if q.From != nil {
		where = append(where, "ts IS NOT NULL AND ts >= ?")
		args = append(args, q.From.UTC().Unix())
	}
	if q.To != nil {
		where = append(where, "ts IS NOT NULL AND ts <= ?")
		args = append(args, q.To.UTC().Unix())
	}
	if q.Type != "" {
		where = append(where, "type = ? COLLATE NOCASE")
		args = append(args, q.Type)
	}
	if q.Source != "" {
		where = append(where, "source = ? COLLATE NOCASE")
		args = append(args, q.Source)
	}
	sqlStr := fmt.Sprintf(
		`SELECT seq,ev_obj_id,item_id,ts,type,source,detail FROM events WHERE %s ORDER BY seq LIMIT %d`,
		strings.Join(where, " AND "), limit+1)
	rows, err := s.db.QueryContext(ctx, sqlStr, args...)
	if err != nil {
		return backend.EventPage{}, err
	}
	defer rows.Close()
	var events []backend.Event
	var seqs []int64
	for rows.Next() {
		var e backend.Event
		var seq int64
		var ts sql.NullInt64
		if err := rows.Scan(&seq, &e.EvObjID, &e.ItemID, &ts, &e.Type, &e.Source, &e.Detail); err != nil {
			return backend.EventPage{}, err
		}
		e.Timestamp = unixToTime(ts)
		events = append(events, e)
		seqs = append(seqs, seq)
	}
	if err := rows.Err(); err != nil {
		return backend.EventPage{}, err
	}
	page := backend.EventPage{}
	if len(events) > limit {
		page.NextCursor = policy.EncodeCursor(policy.Cursor{LastRowID: seqs[limit-1]})
		events = events[:limit]
	}
	page.Events = events
	return page, nil
}

// Search runs over the imported search-hit exports. Offline search does NOT
// search item content; it matches the recorded search-term/preview text from
// the exports. A keyword query matches hits whose term or preview contains the
// text (case-insensitive); a regex query applies the expression to the term and
// preview. This limitation is documented in the README and in the tool schema.
func (s *Store) Search(ctx context.Context, q backend.SearchQuery) (backend.SearchHitPage, error) {
	limit, err := policy.ValidateLimit(q.Page.Limit)
	if err != nil {
		return backend.SearchHitPage{}, err
	}
	cur, err := policy.DecodeCursor(q.Page.Cursor)
	if err != nil {
		return backend.SearchHitPage{}, err
	}

	var re *regexp.Regexp
	where := []string{"seq > ?"}
	args := []any{cur.LastRowID}
	if q.EvObjID != nil {
		where = append(where, "ev_obj_id = ?")
		args = append(args, *q.EvObjID)
	}
	if q.Regex {
		if re, err = regexp.Compile(q.Term); err != nil {
			return backend.SearchHitPage{}, &searchRegexError{cause: err}
		}
	} else if q.Term != "" {
		where = append(where, `(search_term LIKE ? ESCAPE '\' OR preview LIKE ? ESCAPE '\')`)
		like := "%" + escapeLike(q.Term) + "%"
		args = append(args, like, like)
	}

	// For a regex query the filter runs in Go, so rows are scanned until the
	// page fills; seq > cursor keeps that scan resumable and bounded per call.
	sqlStr := fmt.Sprintf(
		`SELECT seq,ev_obj_id,item_id,search_term,full_path,ofs,preview FROM search_hits WHERE %s ORDER BY seq`,
		strings.Join(where, " AND "))
	if re == nil {
		sqlStr += fmt.Sprintf(" LIMIT %d", limit+1)
	}
	rows, err := s.db.QueryContext(ctx, sqlStr, args...)
	if err != nil {
		return backend.SearchHitPage{}, err
	}
	defer rows.Close()

	var hits []backend.SearchHit
	var seqs []int64
	for rows.Next() {
		var h backend.SearchHit
		var seq int64
		if err := rows.Scan(&seq, &h.EvObjID, &h.ItemID, &h.SearchTerm, &h.FullPath, &h.Offset, &h.Preview); err != nil {
			return backend.SearchHitPage{}, err
		}
		if re != nil && !re.MatchString(h.SearchTerm) && !re.MatchString(h.Preview) {
			continue
		}
		hits = append(hits, h)
		seqs = append(seqs, seq)
		if len(hits) > limit {
			break
		}
	}
	if err := rows.Err(); err != nil {
		return backend.SearchHitPage{}, err
	}
	page := backend.SearchHitPage{}
	if len(hits) > limit {
		page.NextCursor = policy.EncodeCursor(policy.Cursor{LastRowID: seqs[limit-1]})
		hits = hits[:limit]
	}
	page.Hits = hits
	return page, nil
}

type searchRegexError struct{ cause error }

func (e *searchRegexError) Error() string { return "invalid search regex: " + e.cause.Error() }
func (e *searchRegexError) Hint() string {
	return "Provide a valid RE2 regular expression, or set regex=false for a keyword search."
}

func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// unixToTime converts a nullable UTC Unix-second column into a *time.Time,
// yielding nil for a NULL (absent) timestamp.
func unixToTime(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := time.Unix(v.Int64, 0).UTC()
	return &t
}
