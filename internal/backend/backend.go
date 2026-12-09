package backend

import "context"

// Backend is the read-only contract implemented by both the offline SQLite
// backend and the live named-pipe backend. No method mutates the case or the
// evidence; this is an architectural invariant, not a runtime toggle.
type Backend interface {
	Case(ctx context.Context) (CaseInfo, error)
	EvidenceObjects(ctx context.Context) ([]EvidenceObject, error)
	Items(ctx context.Context, query ItemQuery) (ItemPage, error)
	Item(ctx context.Context, evObjID, itemID int64) (Item, error)
	Children(ctx context.Context, evObjID, parentID int64, page Page) (ItemPage, error)
	ReadItem(ctx context.Context, evObjID, itemID, offset, length int64) (ReadResult, error)
	Search(ctx context.Context, query SearchQuery) (SearchHitPage, error)
	ReportTables(ctx context.Context) ([]ReportTable, error)
	ReportTableItems(ctx context.Context, tableID int64, page Page) (ItemPage, error)
	Events(ctx context.Context, query EventQuery) (EventPage, error)
	Status(ctx context.Context) (Status, error)
	Close() error
}

// ReadResult carries the bytes returned by ReadItem plus the metadata the MCP
// layer needs to build a bounded, clearly-labelled response. Bytes holds the
// raw slice actually read (already capped by the policy layer); the MCP layer
// is responsible for hex/text encoding and for nesting it under a "content"
// field with the fixed untrusted-evidence note.
type ReadResult struct {
	Bytes     []byte
	TotalSize int64
	Truncated bool
}
