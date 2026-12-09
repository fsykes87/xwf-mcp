package backend

import "context"

// SummaryProvider is an optional capability a backend may implement to power the
// xwf://case/summary resource efficiently. It is intentionally separate from the
// core Backend contract: the resource degrades gracefully when a backend does
// not provide it, so implementing it is not required for correctness.
type SummaryProvider interface {
	CaseSummary(ctx context.Context) (CaseSummary, error)
}

// CaseSummary is bounded orientation data: per-evidence-object and per-category
// item counts plus the total. It never enumerates individual items.
type CaseSummary struct {
	CaseName        string            `json:"case_name"`
	Backend         string            `json:"backend"`
	TotalItems      int64             `json:"total_items"`
	EvidenceObjects []EvidenceSummary `json:"evidence_objects"`
	Categories      []CategoryCount   `json:"type_categories"`
}

// EvidenceSummary is the item count for one evidence object.
type EvidenceSummary struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	ItemCount int64  `json:"item_count"`
}

// CategoryCount is the item count for one type category.
type CategoryCount struct {
	Category string `json:"category"`
	Count    int64  `json:"count"`
}
