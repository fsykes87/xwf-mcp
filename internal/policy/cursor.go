package policy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
)

// Cursor is the opaque pagination token exchanged with MCP clients. Its wire
// form is base64(JSON); clients must treat it as opaque and only ever echo a
// value the server previously returned.
//
// Pagination is keyset-based rather than offset-based so that a page boundary
// is anchored to the last row actually returned. Combined with a deterministic
// sort order this guarantees consecutive pages neither duplicate nor skip
// rows even though each page is a fresh query.
type Cursor struct {
	// LastEvObjID and LastItemID anchor item/report-table/children paging,
	// whose deterministic order is (ev_obj_id, item_id).
	LastEvObjID int64 `json:"eo,omitempty"`
	LastItemID  int64 `json:"it,omitempty"`

	// LastRowID anchors search-hit and event paging, whose deterministic
	// order is the import row identity.
	LastRowID int64 `json:"rid,omitempty"`
}

// MalformedCursorError reports a cursor that is not a token this server issued.
type MalformedCursorError struct {
	cause error
}

func (e *MalformedCursorError) Error() string {
	return "malformed pagination cursor: " + e.cause.Error()
}

func (e *MalformedCursorError) Hint() string {
	return "Omit the cursor to start from the first page, or pass back a cursor value returned by a previous call unchanged."
}

// EncodeCursor renders a Cursor as its opaque wire form.
func EncodeCursor(c Cursor) string {
	raw, err := json.Marshal(c)
	if err != nil {
		// Cursor contains only integers; marshaling cannot fail. Returning
		// an empty cursor here would silently drop paging, so panicking on a
		// truly impossible internal error is preferable to corrupting paging.
		panic("policy: encoding cursor: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// DecodeCursor parses an opaque cursor. An empty string yields the zero Cursor
// (the first page). Any other unparelseable value yields a MalformedCursorError
// so the client receives a structured, self-correcting error.
func DecodeCursor(s string) (Cursor, error) {
	if s == "" {
		return Cursor{}, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return Cursor{}, &MalformedCursorError{cause: err}
	}
	var c Cursor
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Cursor{}, &MalformedCursorError{cause: err}
	}
	return c, nil
}
