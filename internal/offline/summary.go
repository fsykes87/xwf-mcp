package offline

import (
	"context"

	"github.com/fsykes87/xwf-mcp/internal/backend"
)

// CaseSummary computes bounded orientation counts with aggregate queries rather
// than by enumerating items, so it stays cheap on large cases.
func (s *Store) CaseSummary(ctx context.Context) (backend.CaseSummary, error) {
	ci, err := s.Case(ctx)
	if err != nil {
		return backend.CaseSummary{}, err
	}
	out := backend.CaseSummary{CaseName: ci.Name, Backend: "offline"}

	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM items`).Scan(&out.TotalItems); err != nil {
		return backend.CaseSummary{}, err
	}

	evRows, err := s.db.QueryContext(ctx, `
SELECT e.id, e.name, COUNT(i.item_id)
FROM evidence_objects e
LEFT JOIN items i ON i.ev_obj_id = e.id
GROUP BY e.id, e.name ORDER BY e.id`)
	if err != nil {
		return backend.CaseSummary{}, err
	}
	defer evRows.Close()
	for evRows.Next() {
		var es backend.EvidenceSummary
		if err := evRows.Scan(&es.ID, &es.Name, &es.ItemCount); err != nil {
			return backend.CaseSummary{}, err
		}
		out.EvidenceObjects = append(out.EvidenceObjects, es)
	}
	if err := evRows.Err(); err != nil {
		return backend.CaseSummary{}, err
	}

	catRows, err := s.db.QueryContext(ctx, `
SELECT CASE WHEN type_category='' THEN '(uncategorized)' ELSE type_category END AS c,
       COUNT(*) FROM items GROUP BY c ORDER BY c`)
	if err != nil {
		return backend.CaseSummary{}, err
	}
	defer catRows.Close()
	for catRows.Next() {
		var cc backend.CategoryCount
		if err := catRows.Scan(&cc.Category, &cc.Count); err != nil {
			return backend.CaseSummary{}, err
		}
		out.Categories = append(out.Categories, cc)
	}
	return out, catRows.Err()
}

var _ backend.SummaryProvider = (*Store)(nil)
