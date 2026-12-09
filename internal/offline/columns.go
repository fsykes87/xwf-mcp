package offline

import "strings"

// canonical field identifiers used internally after header mapping.
const (
	fEvObjID       = "ev_obj_id"
	fItemID        = "item_id"
	fParentID      = "parent_id"
	fName          = "name"
	fPath          = "full_path"
	fSize          = "size"
	fType          = "type"
	fCategory      = "type_category"
	fCreated       = "created"
	fModified      = "modified"
	fAccessed      = "accessed"
	fRecordChanged = "record_changed"
	fDeleted       = "deleted"
	fMD5           = "md5"
	fSHA1          = "sha1"
	fSHA256        = "sha256"
	fReportTables  = "report_tables"
	fComment       = "comment"
	fRelPath       = "rel_path"

	fEventTime   = "event_time"
	fEventType   = "event_type"
	fEventSource = "event_source"
	fEventDetail = "event_detail"

	fSearchTerm = "search_term"
	fHitOffset  = "hit_offset"
	fHitPreview = "hit_preview"
)

// The alias tables are kept per export kind rather than in one global map: the
// same X-Ways caption (e.g. "Type", "Category", "Offset") denotes different
// fields in a directory-browser export versus an event or search-hit export, so
// a single reverse map would collide. Matching is case-insensitive on the
// trimmed caption. These are small, deliberate tables — an unrecognized caption
// is never guessed into a forensic field — and every entry is exercised by
// import tests. The precise caption set must be confirmed against a real export
// on the analyst's X-Ways version (see NOTES.md "Open questions"); this is the
// single place to adjust it.

var dirBrowserAliases = map[string][]string{
	fEvObjID:       {"evidence object", "ev. obj.", "ev obj", "evidence object number"},
	fItemID:        {"internal id", "int. id", "item id", "internal item id"},
	fParentID:      {"parent id", "parent internal id", "parent int. id"},
	fName:          {"name", "filename", "file name"},
	fPath:          {"path", "full path"},
	fSize:          {"size", "file size"},
	fType:          {"type", "type descr.", "type description"},
	fCategory:      {"category", "type category"},
	fCreated:       {"created", "creation", "creation time"},
	fModified:      {"modified", "modification", "modification time"},
	fAccessed:      {"accessed", "last access", "access time"},
	fRecordChanged: {"record changed", "record update", "record update time", "entry modified"},
	fDeleted:       {"deleted", "deletion", "existent"},
	fMD5:           {"md5", "hash (md5)", "md5 hash"},
	fSHA1:          {"sha-1", "sha1", "hash (sha-1)"},
	fSHA256:        {"sha-256", "sha256", "hash (sha-256)"},
	fReportTables:  {"report tables", "report table", "labels", "label"},
	fComment:       {"comment", "comments"},
	fRelPath:       {"exported file", "exported path", "rel. path", "relative path"},
}

var eventAliases = map[string][]string{
	fEvObjID:     {"evidence object", "ev. obj.", "ev obj"},
	fItemID:      {"internal id", "int. id", "item id"},
	fEventTime:   {"timestamp", "event timestamp", "date/time", "time", "event time"},
	fEventType:   {"event type", "type of event", "type"},
	fEventSource: {"source", "event source", "origin"},
	fEventDetail: {"description", "detail", "details", "event description"},
}

var hitAliases = map[string][]string{
	fEvObjID:    {"evidence object", "ev. obj.", "ev obj"},
	fItemID:     {"internal id", "int. id", "item id"},
	fPath:       {"path", "full path"},
	fSearchTerm: {"search term", "search expression", "keyword", "term"},
	fHitOffset:  {"offset", "physical offset", "logical offset", "hit offset"},
	fHitPreview: {"preview", "context", "excerpt", "text"},
}

var (
	requiredDirBrowser = []string{fEvObjID, fItemID, fName}
	requiredEvents     = []string{fEvObjID, fEventTime}
	requiredHits       = []string{fEvObjID, fSearchTerm}
)

// mapHeaders resolves raw header captions to a map from canonical field name to
// column index, using the supplied per-kind alias table. Unrecognized headers
// are ignored, never guessed.
func mapHeaders(headers []string, aliases map[string][]string) map[string]int {
	reverse := make(map[string]string)
	for field, alist := range aliases {
		for _, a := range alist {
			reverse[a] = field
		}
	}
	out := make(map[string]int)
	for i, h := range headers {
		key := strings.ToLower(strings.TrimSpace(h))
		if field, ok := reverse[key]; ok {
			if _, seen := out[field]; !seen {
				out[field] = i
			}
		}
	}
	return out
}

// missingFields returns the required fields absent from a header mapping.
func missingFields(mapping map[string]int, required []string) []string {
	var missing []string
	for _, f := range required {
		if _, ok := mapping[f]; !ok {
			missing = append(missing, f)
		}
	}
	return missing
}
