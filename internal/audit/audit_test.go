package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogAppendsOneJSONLinePerCall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	id := int64(3)
	if err := l.Log(Record{Tool: "xwf_get_item", Backend: "offline", EvObjID: &id, BytesReturned: 10, DurationMS: 2}); err != nil {
		t.Fatal(err)
	}
	if err := l.Log(Record{Tool: "xwf_case_info", Backend: "offline"}); err != nil {
		t.Fatal(err)
	}
	l.Close()

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var lines int
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lines++
		var r Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("line %d not valid JSON: %v", lines, err)
		}
		if r.Time == "" {
			t.Errorf("line %d missing timestamp", lines)
		}
	}
	if lines != 2 {
		t.Fatalf("audit lines = %d, want 2", lines)
	}
}

func TestLogNeverContainsToken(t *testing.T) {
	// The Record type has no token field; this guards against a future struct
	// change reintroducing one. Arguments must be caller-sanitized.
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, _ := Open(path)
	_ = l.Log(Record{Tool: "t", Backend: "live", Arguments: map[string]any{"ev_obj_id": 1}})
	l.Close()
	data, _ := os.ReadFile(path)
	if strings.Contains(strings.ToLower(string(data)), "token") {
		t.Fatalf("audit record contained the word 'token': %s", data)
	}
}
