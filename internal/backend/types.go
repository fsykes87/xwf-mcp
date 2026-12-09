// Package backend defines the storage-independent contract that both the
// offline (SQLite) and live (named-pipe/X-Tension) implementations satisfy.
//
// The MCP tool layer is written exclusively against this package so that the
// exposed tool schemas remain identical regardless of where the data comes
// from. All identifiers here are X-Ways internal volume-snapshot identifiers,
// never file-system record numbers such as an NTFS MFT entry number.
package backend

import "time"

// Item is the canonical representation of a single volume-snapshot item.
//
// EvObjID and ItemID are X-Ways internal identifiers. They are NOT MFT record
// numbers; the defining-file-system ID (which on NTFS corresponds to the MFT
// number) is a distinct value that X-Ways exposes separately and which this
// contract does not surface as the primary key.
type Item struct {
	EvObjID       int64      `json:"ev_obj_id"`
	ItemID        int64      `json:"item_id"`
	FullPath      string     `json:"full_path"`
	Name          string     `json:"name"`
	Size          int64      `json:"size"`
	Type          string     `json:"type"`
	TypeCategory  string     `json:"type_category"`
	Created       *time.Time `json:"created"`
	Modified      *time.Time `json:"modified"`
	Accessed      *time.Time `json:"accessed"`
	RecordChanged *time.Time `json:"record_changed"`
	Deleted       bool       `json:"deleted"`
	MD5           string     `json:"md5"`
	SHA1          string     `json:"sha1"`
	SHA256        string     `json:"sha256"`
	ReportTables  []string   `json:"report_tables"`
	Comment       string     `json:"comment"`
}

// CaseInfo describes the active case. XWaysVersion is only populated by the
// live backend when X-Ways exposes it through a documented API; it is empty
// for the offline backend.
type CaseInfo struct {
	Name         string `json:"name"`
	Examiner     string `json:"examiner"`
	Backend      string `json:"backend"`
	XWaysVersion string `json:"xways_version"`
}

// EvidenceObject describes one evidence object within the case. Hash fields may
// be empty when the export/live source did not supply an object-level hash.
type EvidenceObject struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	FileSystem string `json:"filesystem"`
	MD5        string `json:"md5"`
	SHA1       string `json:"sha1"`
	SHA256     string `json:"sha256"`
	VolumeInfo string `json:"volume_info"`
}

// ReportTable is a named X-Ways report table (label) plus the number of items
// associated with it.
type ReportTable struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	ItemCount int64  `json:"item_count"`
}

// Event is a single timeline event as exported from or reported by X-Ways.
type Event struct {
	EvObjID   int64      `json:"ev_obj_id"`
	ItemID    int64      `json:"item_id"`
	Timestamp *time.Time `json:"timestamp"`
	Type      string     `json:"type"`
	Source    string     `json:"source"`
	Detail    string     `json:"detail"`
}

// SearchHit is a single search-hit record.
type SearchHit struct {
	EvObjID    int64  `json:"ev_obj_id"`
	ItemID     int64  `json:"item_id"`
	SearchTerm string `json:"search_term"`
	FullPath   string `json:"full_path"`
	Offset     int64  `json:"offset"`
	Preview    string `json:"preview"`
}

// Page carries opaque cursor-based pagination inputs. Cursor is empty for the
// first page. Limit is validated by the policy layer before reaching a backend.
type Page struct {
	Limit  int
	Cursor string
}

// ItemPage is one page of items plus the cursor for the following page.
// NextCursor is empty when no further pages exist.
type ItemPage struct {
	Items      []Item `json:"items"`
	NextCursor string `json:"next_cursor"`
}

// SearchHitPage is one page of search hits.
type SearchHitPage struct {
	Hits       []SearchHit `json:"hits"`
	NextCursor string      `json:"next_cursor"`
}

// EventPage is one page of events.
type EventPage struct {
	Events     []Event `json:"events"`
	NextCursor string  `json:"next_cursor"`
}

// ItemQuery expresses the filterable listing supported by xwf_list_items.
// Nil pointer fields mean "no filter on this dimension".
type ItemQuery struct {
	EvObjID      *int64
	PathPrefix   string
	NameGlob     string
	TypeCategory string
	MinSize      *int64
	MaxSize      *int64
	ModifiedFrom *time.Time
	ModifiedTo   *time.Time
	Deleted      *bool
	Hash         string
	ReportTable  string
	Page         Page
}

// SearchQuery expresses the inputs to xwf_search. Regex requests a regular
// expression match where the backend supports it; otherwise a keyword match is
// performed. A backend that cannot honor Regex must report that rather than
// silently degrading to keyword matching.
type SearchQuery struct {
	EvObjID *int64
	Term    string
	Regex   bool
	Page    Page
}

// EventQuery expresses the inputs to xwf_list_events.
type EventQuery struct {
	EvObjID *int64
	From    *time.Time
	To      *time.Time
	Type    string
	Source  string
	Page    Page
}

// Status is returned by xwf_backend_status. TokenAge and ConnectionState only
// carry meaningful values for the live backend; the offline backend reports
// consistent sentinel values documented in the README.
type Status struct {
	Backend         string `json:"backend"`
	ConnectionState string `json:"connection_state"`
	TokenAge        string `json:"token_age"`
	AuditLogPath    string `json:"audit_log_path"`
}
