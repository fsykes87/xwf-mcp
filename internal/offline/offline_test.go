package offline

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/fsykes87/xwf-mcp/internal/backend"
)

var fixedNow = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

const alphaDir = "../../testdata/case-alpha"

// openAlpha imports the committed case-alpha fixtures into a temp database with
// the exported-files root enabled and returns an open read-only Store.
func openAlpha(t *testing.T) *Store {
	t.Helper()
	db := filepath.Join(t.TempDir(), "case.sqlite")
	_, err := Import(ImportOptions{
		CaseDir:   alphaDir,
		DBPath:    db,
		FilesRoot: filepath.Join(alphaDir, "files"),
		TZ:        "+00:00",
		CaseName:  "Alpha Case",
		Examiner:  "A. Nalyst",
		Now:       fixedNow,
	})
	if err != nil {
		t.Fatalf("import case-alpha: %v", err)
	}
	s, err := Open(db)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func ctx() context.Context { return context.Background() }

func TestImportAlphaStats(t *testing.T) {
	db := filepath.Join(t.TempDir(), "case.sqlite")
	stats, err := Import(ImportOptions{CaseDir: alphaDir, DBPath: db, TZ: "+00:00", Now: fixedNow})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if stats.EvidenceObjects != 2 {
		t.Errorf("evidence objects = %d, want 2", stats.EvidenceObjects)
	}
	if stats.Items != 9 {
		t.Errorf("items = %d, want 9", stats.Items)
	}
	if stats.ReportTables != 4 {
		t.Errorf("report tables = %d, want 4 (Documents, Review, Pictures, Malware)", stats.ReportTables)
	}
	if stats.Events != 5 {
		t.Errorf("events = %d, want 5", stats.Events)
	}
	if stats.SearchHits != 3 {
		t.Errorf("search hits = %d, want 3", stats.SearchHits)
	}
}

func TestCaseInfo(t *testing.T) {
	s := openAlpha(t)
	ci, err := s.Case(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if ci.Name != "Alpha Case" || ci.Examiner != "A. Nalyst" || ci.Backend != "offline" {
		t.Fatalf("case info = %+v", ci)
	}
}

func TestEvidenceObjectsListing(t *testing.T) {
	s := openAlpha(t)
	objs, err := s.EvidenceObjects(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if len(objs) != 2 || objs[0].ID != 1 || objs[1].ID != 2 {
		t.Fatalf("evidence objects = %+v", objs)
	}
}

func TestItemLookup(t *testing.T) {
	s := openAlpha(t)
	it, err := s.Item(ctx(), 1, 3)
	if err != nil {
		t.Fatal(err)
	}
	if it.Name != "report final.docx" {
		t.Errorf("name = %q", it.Name)
	}
	if it.MD5 != "5eb63bbbe01eeed093cb22bb8f5acdc3" {
		t.Errorf("md5 = %q", it.MD5)
	}
	if len(it.ReportTables) != 2 || it.ReportTables[0] != "Documents" || it.ReportTables[1] != "Review" {
		t.Errorf("report tables = %v, want [Documents Review]", it.ReportTables)
	}
	if it.Modified == nil || it.Modified.UTC().Format("2006-01-02 15:04:05") != "2023-03-15 12:30:00" {
		t.Errorf("modified = %v", it.Modified)
	}
}

func TestUnknownEvidenceObject(t *testing.T) {
	s := openAlpha(t)
	_, err := s.Item(ctx(), 9, 1)
	if _, ok := err.(*backend.EvObjNotFoundError); !ok {
		t.Fatalf("got %T (%v), want *EvObjNotFoundError", err, err)
	}
}

func TestUnknownItem(t *testing.T) {
	s := openAlpha(t)
	_, err := s.Item(ctx(), 1, 999)
	if _, ok := err.(*backend.ItemNotFoundError); !ok {
		t.Fatalf("got %T (%v), want *ItemNotFoundError", err, err)
	}
}

func TestChildrenAreDirectOnly(t *testing.T) {
	s := openAlpha(t)
	// John Doe (item 2) has direct children 3,4,5. Its parent Users (item 1)
	// must not appear, and grandchildren do not exist but the point is that
	// children of the root (item 1's children) are not flattened in.
	page, err := s.Children(ctx(), 1, 2, backend.Page{})
	if err != nil {
		t.Fatal(err)
	}
	got := itemIDs(page.Items)
	if len(got) != 3 || got[0] != 3 || got[1] != 4 || got[2] != 5 {
		t.Fatalf("children of item 2 = %v, want [3 4 5]", got)
	}
}

func TestListItemsPathPrefix(t *testing.T) {
	s := openAlpha(t)
	page, err := s.Items(ctx(), backend.ItemQuery{PathPrefix: `C:\Users\John Doe\`})
	if err != nil {
		t.Fatal(err)
	}
	if got := itemIDs(page.Items); len(got) != 3 {
		t.Fatalf("path-prefix items = %v, want the 3 files under John Doe", got)
	}
}

func TestListItemsNameGlob(t *testing.T) {
	s := openAlpha(t)
	page, err := s.Items(ctx(), backend.ItemQuery{NameGlob: "*.txt"})
	if err != nil {
		t.Fatal(err)
	}
	if got := itemIDs(page.Items); len(got) != 1 || got[0] != 5 {
		t.Fatalf("*.txt = %v, want [5]", got)
	}
}

func TestListItemsCategoryFilter(t *testing.T) {
	s := openAlpha(t)
	page, err := s.Items(ctx(), backend.ItemQuery{TypeCategory: "Pictures"})
	if err != nil {
		t.Fatal(err)
	}
	if got := itemIDs(page.Items); len(got) != 2 || got[0] != 4 || got[1] != 12 {
		t.Fatalf("Pictures = %v, want [4 12]", got)
	}
}

func TestListItemsSizeFilters(t *testing.T) {
	s := openAlpha(t)
	min, max := int64(1000), int64(3000)
	page, err := s.Items(ctx(), backend.ItemQuery{MinSize: &min, MaxSize: &max})
	if err != nil {
		t.Fatal(err)
	}
	if got := itemIDs(page.Items); len(got) != 2 || got[0] != 3 || got[1] != 12 {
		t.Fatalf("size 1000..3000 = %v, want [3 12]", got)
	}
}

func TestListItemsDateFilter(t *testing.T) {
	s := openAlpha(t)
	from := time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC)
	page, err := s.Items(ctx(), backend.ItemQuery{ModifiedFrom: &from})
	if err != nil {
		t.Fatal(err)
	}
	if got := itemIDs(page.Items); len(got) != 2 || got[0] != 3 || got[1] != 5 {
		t.Fatalf("modified>=2023 = %v, want [3 5]", got)
	}
}

func TestListItemsDeletedFilter(t *testing.T) {
	s := openAlpha(t)
	del := true
	page, err := s.Items(ctx(), backend.ItemQuery{Deleted: &del})
	if err != nil {
		t.Fatal(err)
	}
	if got := itemIDs(page.Items); len(got) != 1 || got[0] != 4 {
		t.Fatalf("deleted = %v, want [4]", got)
	}
}

func TestListItemsHashFilter(t *testing.T) {
	s := openAlpha(t)
	page, err := s.Items(ctx(), backend.ItemQuery{Hash: "5EB63BBBE01EEED093CB22BB8F5ACDC3"}) // uppercase to prove normalization
	if err != nil {
		t.Fatal(err)
	}
	if got := itemIDs(page.Items); len(got) != 1 || got[0] != 3 {
		t.Fatalf("hash filter = %v, want [3]", got)
	}
}

func TestListItemsReportTableFilter(t *testing.T) {
	s := openAlpha(t)
	page, err := s.Items(ctx(), backend.ItemQuery{ReportTable: "Pictures"})
	if err != nil {
		t.Fatal(err)
	}
	if got := itemIDs(page.Items); len(got) != 2 || got[0] != 4 || got[1] != 12 {
		t.Fatalf("report table Pictures = %v, want [4 12]", got)
	}
}

func TestPaginationNoDuplicatesNoSkips(t *testing.T) {
	s := openAlpha(t)
	seen := map[int64]int{}
	cursor := ""
	pages := 0
	for {
		page, err := s.Items(ctx(), backend.ItemQuery{Page: backend.Page{Limit: 3, Cursor: cursor}})
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range page.Items {
			seen[it.ItemID]++
		}
		pages++
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
		if pages > 10 {
			t.Fatal("pagination did not terminate")
		}
	}
	if len(seen) != 9 {
		t.Fatalf("paged distinct items = %d, want 9", len(seen))
	}
	for id, n := range seen {
		if n != 1 {
			t.Fatalf("item %d returned %d times across pages", id, n)
		}
	}
}

func TestListItemsMalformedCursor(t *testing.T) {
	s := openAlpha(t)
	_, err := s.Items(ctx(), backend.ItemQuery{Page: backend.Page{Cursor: "!!!not-a-cursor"}})
	if err == nil {
		t.Fatal("malformed cursor accepted")
	}
	if _, ok := err.(interface{ Hint() string }); !ok {
		t.Fatalf("malformed cursor error %T lacks a hint", err)
	}
}

func TestListItemsLimitCannotExceed1000(t *testing.T) {
	s := openAlpha(t)
	_, err := s.Items(ctx(), backend.ItemQuery{Page: backend.Page{Limit: 1001}})
	if err == nil {
		t.Fatal("limit 1001 accepted")
	}
}

func TestReportTablesWithCounts(t *testing.T) {
	s := openAlpha(t)
	tables, err := s.ReportTables(ctx())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int64{"Documents": 1, "Malware": 1, "Pictures": 2, "Review": 1}
	if len(tables) != len(want) {
		t.Fatalf("tables = %+v", tables)
	}
	for _, tbl := range tables {
		if want[tbl.Name] != tbl.ItemCount {
			t.Errorf("table %q count = %d, want %d", tbl.Name, tbl.ItemCount, want[tbl.Name])
		}
	}
}

func TestReportTableItems(t *testing.T) {
	s := openAlpha(t)
	tables, _ := s.ReportTables(ctx())
	var picturesID int64
	for _, tbl := range tables {
		if tbl.Name == "Pictures" {
			picturesID = tbl.ID
		}
	}
	page, err := s.ReportTableItems(ctx(), picturesID, backend.Page{})
	if err != nil {
		t.Fatal(err)
	}
	if got := itemIDs(page.Items); len(got) != 2 || got[0] != 4 || got[1] != 12 {
		t.Fatalf("Pictures items = %v, want [4 12]", got)
	}
}

func TestUnknownReportTableListsExistingTables(t *testing.T) {
	s := openAlpha(t)
	_, err := s.ReportTableItems(ctx(), 99999, backend.Page{})
	rte, ok := err.(*backend.ReportTableNotFoundError)
	if !ok {
		t.Fatalf("got %T, want *ReportTableNotFoundError", err)
	}
	if len(rte.Existing) != 4 {
		t.Fatalf("hint should list all 4 existing tables, got %v", rte.Existing)
	}
}

func TestEventsFilters(t *testing.T) {
	s := openAlpha(t)
	all, err := s.Events(ctx(), backend.EventQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(all.Events) != 5 {
		t.Fatalf("all events = %d, want 5", len(all.Events))
	}
	byType, _ := s.Events(ctx(), backend.EventQuery{Type: "Program Execution"})
	if len(byType.Events) != 1 || byType.Events[0].ItemID != 11 {
		t.Fatalf("Program Execution events = %+v", byType.Events)
	}
	eo := int64(2)
	byObj, _ := s.Events(ctx(), backend.EventQuery{EvObjID: &eo})
	if len(byObj.Events) != 2 {
		t.Fatalf("evidence-2 events = %d, want 2", len(byObj.Events))
	}
}

func TestEventsPaginationNoDup(t *testing.T) {
	s := openAlpha(t)
	seen := 0
	distinct := map[string]bool{}
	cursor := ""
	for {
		page, err := s.Events(ctx(), backend.EventQuery{Page: backend.Page{Limit: 2, Cursor: cursor}})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range page.Events {
			distinct[e.Type+e.Detail] = true
			seen++
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	if seen != 5 {
		t.Fatalf("paged events = %d, want 5", seen)
	}
}

func TestSearchKeyword(t *testing.T) {
	s := openAlpha(t)
	page, err := s.Search(ctx(), backend.SearchQuery{Term: "password"})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Hits) != 2 {
		t.Fatalf("keyword 'password' hits = %d, want 2", len(page.Hits))
	}
}

func TestSearchRegex(t *testing.T) {
	s := openAlpha(t)
	page, err := s.Search(ctx(), backend.SearchQuery{Term: "hunter[0-9]", Regex: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Hits) != 1 || page.Hits[0].ItemID != 3 {
		t.Fatalf("regex hits = %+v, want the report item", page.Hits)
	}
}

func TestSearchInvalidRegex(t *testing.T) {
	s := openAlpha(t)
	_, err := s.Search(ctx(), backend.SearchQuery{Term: "(unclosed", Regex: true})
	if err == nil {
		t.Fatal("invalid regex accepted")
	}
	if _, ok := err.(interface{ Hint() string }); !ok {
		t.Fatalf("regex error %T lacks a hint", err)
	}
}

func TestSearchPaginationNoDup(t *testing.T) {
	s := openAlpha(t)
	seen := map[string]int{}
	cursor := ""
	total := 0
	for {
		page, err := s.Search(ctx(), backend.SearchQuery{Page: backend.Page{Limit: 1, Cursor: cursor}})
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range page.Hits {
			seen[h.SearchTerm+h.Preview]++
			total++
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	if total != 3 {
		t.Fatalf("paged search hits = %d, want 3", total)
	}
	for k, n := range seen {
		if n != 1 {
			t.Fatalf("hit %q returned %d times", k, n)
		}
	}
}

func itemIDs(items []backend.Item) []int64 {
	out := make([]int64, len(items))
	for i, it := range items {
		out[i] = it.ItemID
	}
	return out
}
