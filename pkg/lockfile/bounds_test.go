package lockfile

import (
	"strings"
	"testing"
)

// The engine's JSON and TOML limit tests (LockfileParserTest), with its messages: built when they run, too large for
// testdata files.
func TestJSONAndTOMLBounds(t *testing.T) {
	arrays := func(n int) string { return `{"x": [` + strings.TrimSuffix(strings.Repeat("[],", n), ",") + "]}" }
	collections := " holds more than 150,000 arrays and maps, the most the scanner reads in one file."
	values := " holds more than 600,000 values, the most the scanner reads in one file."
	for _, c := range []struct {
		name, file, content, want string
	}{
		// The map, "x" and the arrays in it: 150,000 are read, one more is refused.
		{"JSON collections", "package-lock.json", arrays(149_998), ""},
		{"JSON collections past the limit", "package-lock.json", arrays(149_999), "package-lock.json" + collections},
		// A comma between two values.
		{"JSON values", "composer.lock", `{"x": [` + strings.Repeat("0,", 600_000) + "0]}", ""},
		{"JSON values past the limit", "composer.lock", `{"x": [` + strings.Repeat("0,", 600_001) + "0]}", "composer.lock" + values},
		{"brackets and commas in JSON strings", "composer.lock", `{"x": ["a\\\"` + strings.Repeat("[{", 150_000) + strings.Repeat(",", 600_001) + `"]}`, ""},
		// The array and each of its items.
		{"TOML values", "Cargo.lock", "x = [" + strings.Repeat("0,", 599_998) + "0]", ""},
		{"TOML values past the limit", "Cargo.lock", "x = [" + strings.Repeat("0,", 599_999) + "0]", "Cargo.lock" + values},
		{"TOML collections", "Cargo.lock", "x = [" + strings.Repeat("[],", 149_999) + "]\n", ""},
		{"TOML arrays", "Cargo.lock", "x = [" + strings.Repeat("[],", 150_000) + "]\n", "Cargo.lock" + collections},
		{"TOML inline tables", "Cargo.lock", "x = [" + strings.Repeat("{},", 150_000) + "]\n", "Cargo.lock" + collections},
		{"TOML arrays of tables", "Cargo.lock", strings.Repeat("[[package]]\n", 75_001), "Cargo.lock" + collections},
		// A table counts each time a dotted key names it.
		{"TOML dotted keys", "Cargo.lock", strings.Repeat("a.k = 1\n", 150_001), "Cargo.lock" + collections},
	} {
		t.Run(c.name, func(t *testing.T) {
			// Refused files go through the decoders, files at a limit only through the check (decoding is slow with -race).
			toml := strings.HasSuffix(c.file, ".lock") && c.file != "composer.lock"
			var err error
			switch {
			case c.want != "" && toml:
				_, err = decodeTOML([]byte(c.content), c.file)
			case c.want != "":
				_, err = decodeJSON([]byte(c.content), c.file)
			case toml:
				err = assertTOMLBounds([]byte(c.content), c.file)
			default:
				err = assertJSONBounds([]byte(c.content), c.file)
			}
			if c.want == "" && err != nil || c.want != "" && (err == nil || err.Error() != c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
		})
	}
}

// What the engine's readers refuse past their own limits: json_decode() nests 511 collections, its TOML reader 128.
func TestJSONAndTOMLDepth(t *testing.T) {
	nest := func(open, close string, n int) []byte {
		return []byte(strings.Repeat(open, n) + "1" + strings.Repeat(close, n))
	}
	if _, err := decodeJSON(nest("[", "]", 511), "composer.lock"); err != nil {
		t.Fatal(err)
	}
	if _, err := decodeJSON(nest("[", "]", 512), "composer.lock"); err == nil || !strings.HasPrefix(err.Error(), "composer.lock is not valid JSON: ") {
		t.Fatalf("512 levels: %v", err)
	}
	if _, err := decodeTOML(append([]byte("x = "), nest("[", "]", 128)...), "Cargo.lock"); err != nil {
		t.Fatal(err)
	}
	if _, err := decodeTOML(append([]byte("x = "), nest("[", "]", 129)...), "Cargo.lock"); err == nil || err.Error() != "Cargo.lock is not valid TOML: expected no nesting deeper than 128 on line 1" {
		t.Fatalf("129 levels: %v", err)
	}
}
