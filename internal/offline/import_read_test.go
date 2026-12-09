package offline

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fsykes87/xwf-mcp/internal/backend"
	"github.com/fsykes87/xwf-mcp/internal/policy"
)

// writeFile writes content to dir/name, creating parent directories.
func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	full := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func tab(fields ...string) string { return strings.Join(fields, "\t") }

func TestOfflineReadWithFilesMapping(t *testing.T) {
	s := openAlpha(t)
	res, err := s.ReadItem(ctx(), 1, 5, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.TotalSize != 57 {
		t.Errorf("total_size = %d, want 57", res.TotalSize)
	}
	if res.Truncated {
		t.Error("small file reported truncated")
	}
	if !strings.HasPrefix(string(res.Bytes), "Hello, this is a test note.") {
		t.Errorf("content = %q", string(res.Bytes))
	}
}

func TestReadItemRejectsOffsetPastEOF(t *testing.T) {
	s := openAlpha(t)
	_, err := s.ReadItem(ctx(), 1, 5, 1000, 10)
	eof, ok := err.(*backend.OffsetPastEOFError)
	if !ok {
		t.Fatalf("got %T, want *OffsetPastEOFError", err)
	}
	if eof.TotalSize != 57 {
		t.Errorf("EOF hint total_size = %d, want 57", eof.TotalSize)
	}
}

func TestReadItemCapsLengthAt64KiB(t *testing.T) {
	caseDir := t.TempDir()
	filesRoot := filepath.Join(caseDir, "files")
	big := strings.Repeat("A", int(policy.MaxReadBytes)+5000)
	writeFile(t, filesRoot, "big.bin", big)
	writeFile(t, caseDir, "directory_browser.txt", strings.Join([]string{
		tab("Evidence object", "Internal ID", "Name", "Exported file"),
		tab("1", "1", "big.bin", "big.bin"),
	}, "\n"))

	db := filepath.Join(t.TempDir(), "case.sqlite")
	if _, err := Import(ImportOptions{CaseDir: caseDir, DBPath: db, FilesRoot: filesRoot, Now: fixedNow}); err != nil {
		t.Fatal(err)
	}
	s, err := Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	res, err := s.ReadItem(ctx(), 1, 1, 0, 0) // length 0 => default cap
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(res.Bytes)) != policy.MaxReadBytes {
		t.Fatalf("returned %d bytes, want the 64 KiB cap %d", len(res.Bytes), policy.MaxReadBytes)
	}
	if !res.Truncated {
		t.Error("large read not marked truncated")
	}
}

func TestOfflineReadRequiresFilesRoot(t *testing.T) {
	// case-bravo is imported without a files root.
	db := filepath.Join(t.TempDir(), "case.sqlite")
	if _, err := Import(ImportOptions{CaseDir: "../../testdata/case-bravo", DBPath: db, Now: fixedNow}); err != nil {
		t.Fatal(err)
	}
	s, err := Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, err = s.ReadItem(ctx(), 5, 2, 0, 10)
	if _, ok := err.(*backend.FilesRootUnavailableError); !ok {
		t.Fatalf("got %T, want *FilesRootUnavailableError", err)
	}
}

func TestReadItemContentUnavailableForUnexportedItem(t *testing.T) {
	// Item 4 (secret.jpg) exists but has no Exported file cell.
	s := openAlpha(t)
	_, err := s.ReadItem(ctx(), 1, 4, 0, 10)
	if _, ok := err.(interface{ Hint() string }); !ok {
		t.Fatalf("got %T, want a hinted content-unavailable error", err)
	}
}

func TestEvidencePathCannotEscapeFilesRoot(t *testing.T) {
	caseDir := t.TempDir()
	filesRoot := filepath.Join(caseDir, "files")
	writeFile(t, filesRoot, "inside.txt", "safe")
	// A secret placed above the files root that a traversal path would target.
	writeFile(t, caseDir, "secret.txt", "TOP SECRET")
	writeFile(t, caseDir, "directory_browser.txt", strings.Join([]string{
		tab("Evidence object", "Internal ID", "Name", "Exported file"),
		tab("1", "1", "escaper", "../secret.txt"),
		tab("1", "2", "absolute", "/etc/passwd"),
	}, "\n"))

	db := filepath.Join(t.TempDir(), "case.sqlite")
	if _, err := Import(ImportOptions{CaseDir: caseDir, DBPath: db, FilesRoot: filesRoot, Now: fixedNow}); err != nil {
		t.Fatal(err)
	}
	s, err := Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	for _, itemID := range []int64{1, 2} {
		if _, err := s.ReadItem(ctx(), 1, itemID, 0, 10); err == nil {
			t.Fatalf("item %d: traversal/absolute path was allowed to read outside the files root", itemID)
		} else if _, ok := err.(*pathTraversalError); !ok {
			t.Fatalf("item %d: got %T, want *pathTraversalError", itemID, err)
		}
	}
}

func TestImportRejectsMissingRequiredColumns(t *testing.T) {
	caseDir := t.TempDir()
	// Directory-browser-shaped file missing the Name column, so item identity
	// cannot be mapped. It still classifies as dir-browser because Item ID is
	// present, then fails the required-field check.
	writeFile(t, caseDir, "directory_browser.txt", strings.Join([]string{
		tab("Evidence object", "Internal ID", "Path", "Size"),
		tab("1", "1", `C:\x`, "10"),
	}, "\n"))
	_, err := Import(ImportOptions{CaseDir: caseDir, DBPath: filepath.Join(t.TempDir(), "c.sqlite"), Now: fixedNow})
	// Missing Name means the file no longer classifies as a directory browser
	// export at all (classification needs item id + name), so import reports no
	// usable directory-browser export.
	if err == nil {
		t.Fatal("import accepted an export missing the Name column")
	}
}

func TestImportMissingHeadersErrorIsDescriptive(t *testing.T) {
	// A file that DOES classify as dir-browser (has Item ID + Name) but is then
	// missing the evidence-object column exercises the MissingHeadersError path.
	caseDir := t.TempDir()
	writeFile(t, caseDir, "directory_browser.txt", strings.Join([]string{
		tab("Internal ID", "Name", "Size"),
		tab("1", "a.txt", "10"),
	}, "\n"))
	_, err := Import(ImportOptions{CaseDir: caseDir, DBPath: filepath.Join(t.TempDir(), "c.sqlite"), Now: fixedNow})
	mhe, ok := err.(*MissingHeadersError)
	if !ok {
		t.Fatalf("got %T (%v), want *MissingHeadersError", err, err)
	}
	if len(mhe.Missing) == 0 || len(mhe.Found) == 0 {
		t.Fatalf("MissingHeadersError not descriptive: %+v", mhe)
	}
}

func TestImportRequiresTimezoneForTimestamps(t *testing.T) {
	// case-alpha carries timestamps; importing without --tz must fail rather
	// than assume a timezone.
	_, err := Import(ImportOptions{CaseDir: alphaDir, DBPath: filepath.Join(t.TempDir(), "c.sqlite"), Now: fixedNow})
	if err == nil || !strings.Contains(err.Error(), "timezone") {
		t.Fatalf("expected a timezone error, got %v", err)
	}
}

func TestTimestampsConvertedToUTC(t *testing.T) {
	// Import with a +02:00 display offset; 2023-03-15 12:30:00 local => 10:30 UTC.
	db := filepath.Join(t.TempDir(), "case.sqlite")
	if _, err := Import(ImportOptions{CaseDir: alphaDir, DBPath: db, TZ: "+02:00", Now: fixedNow}); err != nil {
		t.Fatal(err)
	}
	s, err := Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	it, err := s.Item(ctx(), 1, 3)
	if err != nil {
		t.Fatal(err)
	}
	if got := it.Modified.UTC().Format("2006-01-02 15:04:05"); got != "2023-03-15 10:30:00" {
		t.Fatalf("modified in UTC = %q, want 2023-03-15 10:30:00 (12:30 +02:00)", got)
	}
}

func TestSchemaHasExpectedTablesAndIndexes(t *testing.T) {
	db := filepath.Join(t.TempDir(), "case.sqlite")
	if _, err := Import(ImportOptions{CaseDir: alphaDir, DBPath: db, TZ: "+00:00", Now: fixedNow}); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", db)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	names := func(kind string) map[string]bool {
		rows, err := raw.Query(`SELECT name FROM sqlite_master WHERE type=?`, kind)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]bool{}
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				t.Fatal(err)
			}
			out[n] = true
		}
		return out
	}

	tables := names("table")
	for _, want := range []string{"meta", "evidence_objects", "items", "report_tables", "item_report_tables", "events", "search_hits"} {
		if !tables[want] {
			t.Errorf("missing table %q", want)
		}
	}
	indexes := names("index")
	for _, want := range []string{"idx_items_path", "idx_items_name", "idx_items_category", "idx_items_modified", "idx_items_md5", "idx_items_parent", "idx_events_ts", "idx_hits_term"} {
		if !indexes[want] {
			t.Errorf("missing index %q", want)
		}
	}
}
