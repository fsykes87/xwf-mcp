package policy

import "testing"

func TestValidateLimitDefaultsWhenOmitted(t *testing.T) {
	got, err := ValidateLimit(0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != DefaultPageLimit {
		t.Fatalf("limit 0 = %d, want default %d", got, DefaultPageLimit)
	}
}

func TestItemsLimitCannotExceed1000(t *testing.T) {
	if _, err := ValidateLimit(MaxPageLimit + 1); err == nil {
		t.Fatalf("limit %d was accepted; the cap must never be silently applied", MaxPageLimit+1)
	}
	got, err := ValidateLimit(MaxPageLimit)
	if err != nil || got != MaxPageLimit {
		t.Fatalf("limit at the cap must be accepted, got (%d, %v)", got, err)
	}
}

func TestValidateLimitRejectsNegative(t *testing.T) {
	if _, err := ValidateLimit(-1); err == nil {
		t.Fatal("negative limit was accepted")
	}
}

func TestReadItemCapsLengthAt64KiB(t *testing.T) {
	if _, err := ValidateReadLength(MaxReadBytes + 1); err == nil {
		t.Fatalf("read length above %d was accepted", MaxReadBytes)
	}
	got, err := ValidateReadLength(0)
	if err != nil || got != MaxReadBytes {
		t.Fatalf("length 0 must default to the cap, got (%d, %v)", got, err)
	}
	if got, err := ValidateReadLength(1024); err != nil || got != 1024 {
		t.Fatalf("in-range length changed, got (%d, %v)", got, err)
	}
}

func TestValidateReadLengthRejectsNegative(t *testing.T) {
	if _, err := ValidateReadLength(-5); err == nil {
		t.Fatal("negative read length was accepted")
	}
}

func TestValidateOffsetRejectsNegative(t *testing.T) {
	if err := ValidateOffset(-1); err == nil {
		t.Fatal("negative offset was accepted")
	}
	if err := ValidateOffset(0); err != nil {
		t.Fatalf("zero offset rejected: %v", err)
	}
}

func TestCursorRoundTrips(t *testing.T) {
	in := Cursor{LastEvObjID: 3, LastItemID: 812}
	out, err := DecodeCursor(EncodeCursor(in))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out != in {
		t.Fatalf("cursor round-trip mismatch: %+v != %+v", out, in)
	}
}

func TestEmptyCursorIsFirstPage(t *testing.T) {
	out, err := DecodeCursor("")
	if err != nil {
		t.Fatalf("empty cursor errored: %v", err)
	}
	if out != (Cursor{}) {
		t.Fatalf("empty cursor decoded to %+v, want zero", out)
	}
}

func TestMalformedCursorProducesStructuredError(t *testing.T) {
	cases := []string{"not base64!!!", "YWJj", "eyJib2d1cyI6MX0"} // junk, valid-b64-invalid-json, unknown field
	for _, c := range cases {
		_, err := DecodeCursor(c)
		if err == nil {
			t.Fatalf("cursor %q was accepted", c)
		}
		if _, ok := err.(*MalformedCursorError); !ok {
			t.Fatalf("cursor %q gave %T, want *MalformedCursorError", c, err)
		}
	}
}
