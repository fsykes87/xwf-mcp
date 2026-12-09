package backend

import "fmt"

// HintError is any error that can supply a corrective hint to the MCP client.
// The MCP boundary uses Hint to populate the "hint" field of the structured
// error contract. Internal wrapping context stays in Error() and is logged to
// the audit trail; it is never surfaced verbatim to the client.
type HintError interface {
	error
	Hint() string
}

// EvObjNotFoundError reports an evidence object that does not exist.
type EvObjNotFoundError struct {
	EvObjID int64
}

func (e *EvObjNotFoundError) Error() string {
	return fmt.Sprintf("evidence object %d was not found", e.EvObjID)
}

func (e *EvObjNotFoundError) Hint() string {
	return "List evidence objects with xwf_list_evidence."
}

// ItemNotFoundError reports an item that does not exist within an evidence
// object that does exist. The distinction matters: the hint tells the caller
// the evidence object is valid so they know to re-check the item ID.
type ItemNotFoundError struct {
	EvObjID int64
	ItemID  int64
}

func (e *ItemNotFoundError) Error() string {
	return fmt.Sprintf("item %d was not found in evidence object %d", e.ItemID, e.EvObjID)
}

func (e *ItemNotFoundError) Hint() string {
	return fmt.Sprintf("Evidence object %d exists; verify the X-Ways internal item ID.", e.EvObjID)
}

// ReportTableNotFoundError reports an unknown report table. Existing carries
// the currently-known table names so the hint can enumerate valid choices.
type ReportTableNotFoundError struct {
	Requested string
	Existing  []string
}

func (e *ReportTableNotFoundError) Error() string {
	return "report table not found"
}

func (e *ReportTableNotFoundError) Hint() string {
	if len(e.Existing) == 0 {
		return "No report tables exist in this case."
	}
	out := "Existing report tables: "
	for i, name := range e.Existing {
		if i > 0 {
			out += ", "
		}
		out += name
	}
	return out
}

// OffsetPastEOFError reports a read whose offset is at or beyond end of item.
type OffsetPastEOFError struct {
	TotalSize int64
}

func (e *OffsetPastEOFError) Error() string {
	return "offset is beyond end of item"
}

func (e *OffsetPastEOFError) Hint() string {
	return fmt.Sprintf("total_size=%d", e.TotalSize)
}

// FilesRootUnavailableError reports that offline content reads were requested
// but the case was imported without an exported-files root.
type FilesRootUnavailableError struct{}

func (e *FilesRootUnavailableError) Error() string {
	return "offline content reading is unavailable for this case"
}

func (e *FilesRootUnavailableError) Hint() string {
	return "Re-import with 'xwf-mcp import --case <dir> --files <dir>', or use the live backend to read item content."
}
