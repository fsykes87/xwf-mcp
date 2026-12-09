// Package policy centralizes the read-only server's hard limits so that no
// individual backend can accidentally exceed them. Callers validate untrusted
// inputs here before they reach a Backend implementation.
package policy

import "fmt"

const (
	// MaxReadBytes is the hard ceiling on bytes returned by a single
	// xwf_read_item call.
	MaxReadBytes int64 = 64 * 1024

	// DefaultPageLimit applies when a list request omits a limit.
	DefaultPageLimit = 100

	// MaxPageLimit is the hard ceiling on rows returned by any list tool.
	MaxPageLimit = 1000
)

// LimitError reports a rejected pagination limit.
type LimitError struct {
	Requested int
}

func (e *LimitError) Error() string {
	return fmt.Sprintf("invalid limit %d", e.Requested)
}

func (e *LimitError) Hint() string {
	return fmt.Sprintf("limit must be between 1 and %d; omit it to use the default of %d", MaxPageLimit, DefaultPageLimit)
}

// ValidateLimit resolves a client-supplied limit into an effective limit.
//
//	limit == 0            -> DefaultPageLimit (the field was omitted)
//	limit < 0             -> rejected
//	limit > MaxPageLimit  -> rejected (the cap is never silently applied)
//	otherwise             -> the limit unchanged
//
// Rejecting rather than silently clamping an over-limit request is deliberate:
// a client asking for more than the cap must be told, not quietly truncated.
func ValidateLimit(limit int) (int, error) {
	switch {
	case limit == 0:
		return DefaultPageLimit, nil
	case limit < 0:
		return 0, &LimitError{Requested: limit}
	case limit > MaxPageLimit:
		return 0, &LimitError{Requested: limit}
	default:
		return limit, nil
	}
}

// ReadLengthError reports a rejected read length.
type ReadLengthError struct {
	Requested int64
}

func (e *ReadLengthError) Error() string {
	return fmt.Sprintf("invalid read length %d", e.Requested)
}

func (e *ReadLengthError) Hint() string {
	return fmt.Sprintf("length must be between 1 and %d bytes", MaxReadBytes)
}

// ValidateReadLength resolves a client-supplied read length into an effective
// length. A length of 0 defaults to the maximum; negative is rejected; any
// value above MaxReadBytes is rejected rather than silently capped, matching
// the pagination-limit policy.
func ValidateReadLength(length int64) (int64, error) {
	switch {
	case length == 0:
		return MaxReadBytes, nil
	case length < 0:
		return 0, &ReadLengthError{Requested: length}
	case length > MaxReadBytes:
		return 0, &ReadLengthError{Requested: length}
	default:
		return length, nil
	}
}

// ValidateOffset rejects a negative offset. The offset-past-EOF condition
// depends on the item size and is enforced by the backend, which alone knows
// the total size.
func ValidateOffset(offset int64) error {
	if offset < 0 {
		return &ReadLengthError{Requested: offset}
	}
	return nil
}
