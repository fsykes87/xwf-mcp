package live

import (
	"context"

	"github.com/fsykes87/xwf-mcp/internal/backend"
	"github.com/fsykes87/xwf-mcp/internal/policy"
)

// The params structs define the pipe protocol's request bodies. They mirror the
// Backend query types but carry only JSON-friendly fields, keeping the wire
// contract explicit and documented rather than reflecting Go types directly.

type pageParams struct {
	Limit  int    `json:"limit"`
	Cursor string `json:"cursor,omitempty"`
}

func (c *Client) Case(ctx context.Context) (backend.CaseInfo, error) {
	var ci backend.CaseInfo
	if err := c.call(ctx, "case", nil, &ci); err != nil {
		return backend.CaseInfo{}, err
	}
	ci.Backend = "live"
	return ci, nil
}

func (c *Client) EvidenceObjects(ctx context.Context) ([]backend.EvidenceObject, error) {
	var out struct {
		EvidenceObjects []backend.EvidenceObject `json:"evidence_objects"`
	}
	if err := c.call(ctx, "evidence", nil, &out); err != nil {
		return nil, err
	}
	return out.EvidenceObjects, nil
}

func (c *Client) Item(ctx context.Context, evObjID, itemID int64) (backend.Item, error) {
	params := map[string]int64{"ev_obj_id": evObjID, "item_id": itemID}
	var it backend.Item
	if err := c.call(ctx, "item", params, &it); err != nil {
		return backend.Item{}, err
	}
	return it, nil
}

func (c *Client) Children(ctx context.Context, evObjID, parentID int64, page backend.Page) (backend.ItemPage, error) {
	limit, err := policy.ValidateLimit(page.Limit)
	if err != nil {
		return backend.ItemPage{}, err
	}
	params := map[string]any{
		"ev_obj_id": evObjID, "parent_id": parentID,
		"page": pageParams{Limit: limit, Cursor: page.Cursor},
	}
	var out backend.ItemPage
	if err := c.call(ctx, "children", params, &out); err != nil {
		return backend.ItemPage{}, err
	}
	return out, nil
}

func (c *Client) Items(ctx context.Context, q backend.ItemQuery) (backend.ItemPage, error) {
	limit, err := policy.ValidateLimit(q.Page.Limit)
	if err != nil {
		return backend.ItemPage{}, err
	}
	params := map[string]any{
		"ev_obj_id":     q.EvObjID,
		"path_prefix":   q.PathPrefix,
		"name_glob":     q.NameGlob,
		"type_category": q.TypeCategory,
		"min_size":      q.MinSize,
		"max_size":      q.MaxSize,
		"deleted":       q.Deleted,
		"hash":          q.Hash,
		"report_table":  q.ReportTable,
		"page":          pageParams{Limit: limit, Cursor: q.Page.Cursor},
	}
	if q.ModifiedFrom != nil {
		params["modified_from"] = q.ModifiedFrom.UTC().Unix()
	}
	if q.ModifiedTo != nil {
		params["modified_to"] = q.ModifiedTo.UTC().Unix()
	}
	var out backend.ItemPage
	if err := c.call(ctx, "items", params, &out); err != nil {
		return backend.ItemPage{}, err
	}
	return out, nil
}

func (c *Client) ReadItem(ctx context.Context, evObjID, itemID, offset, length int64) (backend.ReadResult, error) {
	if err := policy.ValidateOffset(offset); err != nil {
		return backend.ReadResult{}, err
	}
	length, err := policy.ValidateReadLength(length)
	if err != nil {
		return backend.ReadResult{}, err
	}
	params := map[string]int64{"ev_obj_id": evObjID, "item_id": itemID, "offset": offset, "length": length}
	var out backend.ReadResult
	if err := c.call(ctx, "read", params, &out); err != nil {
		return backend.ReadResult{}, err
	}
	// Defense in depth: never let a misbehaving bridge exceed the read cap.
	if int64(len(out.Bytes)) > policy.MaxReadBytes {
		out.Bytes = out.Bytes[:policy.MaxReadBytes]
		out.Truncated = true
	}
	return out, nil
}

func (c *Client) Search(ctx context.Context, q backend.SearchQuery) (backend.SearchHitPage, error) {
	limit, err := policy.ValidateLimit(q.Page.Limit)
	if err != nil {
		return backend.SearchHitPage{}, err
	}
	params := map[string]any{
		"ev_obj_id": q.EvObjID, "term": q.Term, "regex": q.Regex,
		"page": pageParams{Limit: limit, Cursor: q.Page.Cursor},
	}
	var out backend.SearchHitPage
	if err := c.call(ctx, "search", params, &out); err != nil {
		return backend.SearchHitPage{}, err
	}
	return out, nil
}

func (c *Client) ReportTables(ctx context.Context) ([]backend.ReportTable, error) {
	var out struct {
		ReportTables []backend.ReportTable `json:"report_tables"`
	}
	if err := c.call(ctx, "report_tables", nil, &out); err != nil {
		return nil, err
	}
	return out.ReportTables, nil
}

func (c *Client) ReportTableItems(ctx context.Context, tableID int64, page backend.Page) (backend.ItemPage, error) {
	limit, err := policy.ValidateLimit(page.Limit)
	if err != nil {
		return backend.ItemPage{}, err
	}
	params := map[string]any{"table_id": tableID, "page": pageParams{Limit: limit, Cursor: page.Cursor}}
	var out backend.ItemPage
	if err := c.call(ctx, "report_table_items", params, &out); err != nil {
		return backend.ItemPage{}, err
	}
	return out, nil
}

func (c *Client) Events(ctx context.Context, q backend.EventQuery) (backend.EventPage, error) {
	limit, err := policy.ValidateLimit(q.Page.Limit)
	if err != nil {
		return backend.EventPage{}, err
	}
	params := map[string]any{
		"ev_obj_id": q.EvObjID, "type": q.Type, "source": q.Source,
		"page": pageParams{Limit: limit, Cursor: q.Page.Cursor},
	}
	if q.From != nil {
		params["from"] = q.From.UTC().Unix()
	}
	if q.To != nil {
		params["to"] = q.To.UTC().Unix()
	}
	var out backend.EventPage
	if err := c.call(ctx, "events", params, &out); err != nil {
		return backend.EventPage{}, err
	}
	return out, nil
}

// Status reports live connection health without a protocol round trip beyond a
// connection attempt, plus the token age derived from the session start time.
func (c *Client) Status(ctx context.Context) (backend.Status, error) {
	c.mu.Lock()
	state := "connected"
	if err := c.connectLocked(); err != nil {
		state = "disconnected"
	}
	age := c.tokenAge()
	c.mu.Unlock()
	return backend.Status{Backend: "live", ConnectionState: state, TokenAge: age}, nil
}
