package offline

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// tsLayouts are the timestamp formats accepted from exports. Only unambiguous
// ISO-style layouts are supported; locale-specific day/month orderings are
// deliberately excluded so an ambiguous value can never be silently
// mis-parsed into the wrong date.
var tsLayouts = []string{
	"2006-01-02 15:04:05.000",
	"2006-01-02 15:04:05",
	"2006-01-02T15:04:05.000",
	"2006-01-02T15:04:05",
	"2006-01-02 15:04",
	"2006-01-02",
}

// parseDisplayTZ resolves an importer timezone specification into a fixed
// location. Accepted forms: "UTC"/"Z", or a fixed offset "+HH:MM"/"-HH:MM".
// A fixed offset is required (rather than an IANA name) because X-Ways records
// a case display offset, and using it verbatim avoids DST-guessing over
// historical timestamps.
func parseDisplayTZ(spec string) (*time.Location, error) {
	s := strings.TrimSpace(spec)
	switch strings.ToUpper(s) {
	case "UTC", "Z", "+00:00", "-00:00", "+0000":
		return time.UTC, nil
	}
	sign := 1
	switch {
	case strings.HasPrefix(s, "+"):
		s = s[1:]
	case strings.HasPrefix(s, "-"):
		sign = -1
		s = s[1:]
	default:
		return nil, fmt.Errorf("timezone %q must be UTC or a fixed offset like +02:00", spec)
	}
	s = strings.ReplaceAll(s, ":", "")
	if len(s) != 4 {
		return nil, fmt.Errorf("timezone offset %q must have the form +HH:MM", spec)
	}
	hh, err1 := strconv.Atoi(s[:2])
	mm, err2 := strconv.Atoi(s[2:])
	if err1 != nil || err2 != nil || hh > 14 || mm >= 60 {
		return nil, fmt.Errorf("timezone offset %q is not a valid +HH:MM value", spec)
	}
	secs := sign * (hh*3600 + mm*60)
	return time.FixedZone(spec, secs), nil
}

// parseTimestamp interprets a display-timezone timestamp string and returns its
// UTC Unix-second value. An empty string yields (0, false, nil) meaning "no
// timestamp". An unparseable non-empty value is an error rather than a silent
// zero, so timestamp corruption cannot pass unnoticed.
func parseTimestamp(s string, loc *time.Location) (int64, bool, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false, nil
	}
	if loc == nil {
		// A timestamp is present but no display timezone was configured.
		// Refusing here prevents silently assuming the host's local zone.
		return 0, false, fmt.Errorf("timestamp %q present but no display timezone was provided; pass --tz (e.g. --tz +00:00)", s)
	}
	for _, layout := range tsLayouts {
		if t, err := time.ParseInLocation(layout, s, loc); err == nil {
			return t.UTC().Unix(), true, nil
		}
	}
	return 0, false, fmt.Errorf("timestamp %q does not match a supported layout (expected ISO form like 2006-01-02 15:04:05)", s)
}

// parseInt64 parses a size or numeric identifier, tolerating thousands
// separators and surrounding whitespace that appear in some exports. An empty
// value yields 0.
func parseInt64(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	s = strings.ReplaceAll(s, ",", "")
	s = strings.ReplaceAll(s, " ", "")
	return strconv.ParseInt(s, 10, 64)
}

// deletedMarkers maps the recognized textual deletion-state values to a boolean.
// A value outside this set is reported as an error rather than defaulted, so an
// unrecognized deletion caption cannot silently mark evidence as present.
var deletedMarkers = map[string]bool{
	"":                    false,
	"no":                  false,
	"false":               false,
	"0":                   false,
	"existing":            false,
	"existent":            false,
	"present":             false,
	"yes":                 true,
	"true":                true,
	"1":                   true,
	"deleted":             true,
	"previously existing": true,
}

func parseDeleted(s string) (bool, error) {
	key := strings.ToLower(strings.TrimSpace(s))
	if v, ok := deletedMarkers[key]; ok {
		return v, nil
	}
	return false, fmt.Errorf("unrecognized deletion-state value %q", s)
}

// splitReportTables splits a report-table cell into individual table names.
// X-Ways delimits multiple labels with a comma and space; a semicolon is also
// accepted. Empty entries are dropped.
func splitReportTables(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	fields := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' })
	var out []string
	for _, f := range fields {
		if v := strings.TrimSpace(f); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// normalizeHash lowercases and trims a hash string and rejects obvious
// non-hash placeholder text (e.g. "n/a") by returning empty. Hashes may
// legitimately be empty.
func normalizeHash(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "", "n/a", "na", "-", "not computed", "not hashed":
		return ""
	}
	return s
}
