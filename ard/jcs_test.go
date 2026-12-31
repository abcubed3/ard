// Tests RFC 8785 JSON Canonicalization Scheme (JCS) string escaping, UTF-16 ordering, and number formatting.

package ard

import (
	"bytes"
	"math"
	"testing"
)

func TestJCSStringAndUTF16AndNumberFormatting(t *testing.T) {
	var buf bytes.Buffer
	writeJCSString(&buf, "\"\\\b\f\n\r\t\x00\x1fok")
	wantStr := `"\"\\\b\f\n\r\t\u0000\u001fok"`
	if buf.String() != wantStr {
		t.Fatalf("writeJCSString = %s, want %s", buf.String(), wantStr)
	}

	// Per RFC 8785, UTF-16 code units place surrogate pair U+1F600 (0xD83D 0xDE00)
	// before BMP U+FF01 (0xFF01).
	if compareUTF16("\U0001f600", "\uff01") >= 0 {
		t.Fatalf("expected U+1F600 < U+FF01 in UTF-16 order")
	}
	if compareUTF16("\uff01", "\U0001f600") <= 0 {
		t.Fatalf("expected U+FF01 > U+1F600 in UTF-16 order")
	}
	if compareUTF16("a", "ab") >= 0 {
		t.Fatalf("expected \"a\" < \"ab\"")
	}
	if compareUTF16("ab", "a") <= 0 {
		t.Fatalf("expected \"ab\" > \"a\"")
	}
	if compareUTF16("same", "same") != 0 {
		t.Fatalf("expected equal strings to return 0")
	}

	cases := []struct {
		in   float64
		want string
	}{
		{0, "0"},
		{math.Copysign(0, -1), "0"},
		{1e-6, "0.000001"},
		{42.5, "42.5"},
		{-123, "-123"},
		{1e-7, "1e-07"},
		{1e21, "1e+21"},
		{-1e25, "-1e+25"},
	}
	for _, tc := range cases {
		if got := formatJCSNumber(tc.in); got != tc.want {
			t.Errorf("formatJCSNumber(%g) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestJCSCanonicalizeAndErrors(t *testing.T) {
	got, err := Canonicalize([]byte(`[ null , false , true , { "\uFF01": 1, "\uD83D\uDE00": 2 } ]`))
	if err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}
	want := "[null,false,true,{\"\U0001f600\":2,\"\uff01\":1}]"
	if string(got) != want {
		t.Fatalf("got %q, want %q", string(got), want)
	}

	for _, raw := range []string{
		`{"a":1}{"b":2}`,
		`{"a":1`,
		`[1,2`,
		`{"a":{"b":1,"b":2}}`,
		`{"a":1e999}`,
	} {
		if err := ValidateJCS([]byte(raw)); err == nil {
			t.Errorf("ValidateJCS(%s) expected error, got nil", raw)
		}
	}

	if _, err := MarshalCanonical(math.NaN()); err == nil {
		t.Fatalf("expected error marshaling NaN")
	}
}
