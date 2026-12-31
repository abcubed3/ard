package ard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// SHA256Digest computes the lowercase hex SHA-256 digest prefixed with "sha256:".
func SHA256Digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ValidateJCS checks that raw is valid input to RFC 8785 JSON Canonicalization
// Scheme: valid UTF-8, syntactically valid single JSON value, no duplicate object
// keys at any depth, and no non-finite numbers (ARD §5.1, §D.2).
func ValidateJCS(raw []byte) error {
	_, err := parseJCSValue(raw)
	return err
}

// Canonicalize transforms valid JSON into its deterministic RFC 8785 canonical
// byte representation (UTF-16 code-unit sorted object keys, ECMA-262 numbers,
// minimal string escaping, no insignificant whitespace).
func Canonicalize(raw []byte) ([]byte, error) {
	val, err := parseJCSValue(raw)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.Grow(len(raw))
	if err := writeJCSValue(&buf, val); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// MarshalCanonical marshals v as JSON and returns its RFC 8785 canonical form.
func MarshalCanonical(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("ard: marshaling JSON: %w", err)
	}
	return Canonicalize(raw)
}

type jcsKV struct {
	key string
	val any
}

func parseJCSValue(raw []byte) (any, error) {
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("ard: invalid UTF-8 sequence in JSON document")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	val, err := readJCSToken(dec)
	if err != nil {
		return nil, err
	}
	// Ensure no trailing tokens exist.
	if extra, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, fmt.Errorf("ard: trailing JSON error: %w", err)
		}
		return nil, fmt.Errorf("ard: unexpected trailing token %v", extra)
	}
	return val, nil
}

func readJCSToken(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("ard: invalid JSON: %w", err)
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			seen := make(map[string]struct{})
			var pairs []jcsKV
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, fmt.Errorf("ard: invalid object key: %w", err)
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, fmt.Errorf("ard: expected string object key, got %T", keyTok)
				}
				if _, dup := seen[key]; dup {
					return nil, fmt.Errorf("ard: duplicate object key %q violates RFC 8785 JCS", key)
				}
				seen[key] = struct{}{}
				v, err := readJCSToken(dec)
				if err != nil {
					return nil, err
				}
				pairs = append(pairs, jcsKV{key: key, val: v})
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim('}') {
				return nil, fmt.Errorf("ard: unterminated JSON object")
			}
			return pairs, nil
		case '[':
			var arr []any
			for dec.More() {
				v, err := readJCSToken(dec)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim(']') {
				return nil, fmt.Errorf("ard: unterminated JSON array")
			}
			return arr, nil
		default:
			return nil, fmt.Errorf("ard: unexpected delimiter %q", t)
		}
	case json.Number:
		f, err := strconv.ParseFloat(t.String(), 64)
		if err != nil {
			return nil, fmt.Errorf("ard: invalid number %q: %w", t.String(), err)
		}
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, fmt.Errorf("ard: non-finite number %q violates RFC 8785 JCS", t.String())
		}
		return f, nil
	case string, bool, nil:
		return t, nil
	default:
		return nil, fmt.Errorf("ard: unexpected JSON token type %T", tok)
	}
}

func compareUTF16(a, b string) int {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := min(len(ua), len(ub))
	for i := range n {
		if ua[i] < ub[i] {
			return -1
		}
		if ua[i] > ub[i] {
			return 1
		}
	}
	if len(ua) < len(ub) {
		return -1
	}
	if len(ua) > len(ub) {
		return 1
	}
	return 0
}

func writeJCSString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

func formatJCSNumber(f float64) string {
	if f == 0 {
		return "0"
	}
	neg := f < 0
	abs := f
	if neg {
		abs = -f
	}
	// RFC 8785 / ES6 Number.prototype.toString(): use fixed notation for
	// 1e-6 <= |f| < 1e21, otherwise shortest exponential notation.
	var s string
	if abs >= 1e-6 && abs < 1e21 {
		s = strconv.FormatFloat(abs, 'f', -1, 64)
	} else {
		s = strconv.FormatFloat(abs, 'e', -1, 64)
	}
	if neg {
		return "-" + s
	}
	return s
}

func writeJCSValue(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) {
			return fmt.Errorf("ard: non-finite number violates RFC 8785 JCS")
		}
		buf.WriteString(formatJCSNumber(val))
	case string:
		writeJCSString(buf, val)
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJCSValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case []jcsKV:
		sorted := slices.Clone(val)
		slices.SortFunc(sorted, func(a, b jcsKV) int {
			return compareUTF16(a.key, b.key)
		})
		buf.WriteByte('{')
		for i, kv := range sorted {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJCSString(buf, kv.key)
			buf.WriteByte(':')
			if err := writeJCSValue(buf, kv.val); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("ard: unsupported JCS value type %T", v)
	}
	return nil
}
