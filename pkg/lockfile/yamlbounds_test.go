package lockfile

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// The engine's YAML bounds tests (LockfileParserTest) whose inputs are too large for testdata files, with the
// engine's messages. The small ones are golden cases (testdata/errors-yaml).

func stair(levels int, line func(int) string) string {
	var b strings.Builder
	for i := range levels {
		b.WriteString(line(i))
	}
	return b.String()
}

func TestYAMLBoundsRefuse(t *testing.T) {
	text := strings.Repeat("a", 70_000)
	t95 := strings.Repeat("x", 95_000)
	keys := func(n int) func(int) string {
		return func(i int) string { return strings.Repeat(" ", 2*i) + fmt.Sprintf("l%d:\n", i) }
	}
	nested := "pnpm-lock.yaml nests more than 40 MB of lines by line %d (each counted once per level it is nested under), the most the scanner reads in a YAML lockfile."
	for _, c := range []struct {
		name, yaml, want string
	}{
		{"too many lines", "lockfileVersion: '9.0'\n" + strings.Repeat("\n", 300_000), "pnpm-lock.yaml has more than 300,000 lines, the most the scanner reads in a YAML lockfile."},
		{"flow on one line", "lockfileVersion: '9.0'\nsettings: {x: " + text + "}\n", "pnpm-lock.yaml has a flow collection of more than 65,536 bytes on line 2."},
		{"flow nested over several lines", "lockfileVersion: '9.0'\nsettings:\n  x: [\n    {y: [" + strings.Repeat("a,\n      ", 10_000) + "]}\n  ]\n", "pnpm-lock.yaml has a flow collection of more than 65,536 bytes on line 3."},
		{"a quoted bracket does not end a flow", "x: {a: '}''}', b: \"\\\"}\", c: " + text + "}\n", "pnpm-lock.yaml has a flow collection of more than 65,536 bytes on line 1."},
		{"a comment does not end a flow", "x: {a: 1, # }\n  b: " + text + "}\n", "pnpm-lock.yaml has a flow collection of more than 65,536 bytes on line 1."},
		{"flow after a sequence entry", "x:\n  - [" + text + "]\n", "pnpm-lock.yaml has a flow collection of more than 65,536 bytes on line 2."},
		{"flow after a block scalar", "x: |\n  [}\n  [ '\ny: {a: ']', b: " + text + "}\n", "pnpm-lock.yaml has a flow collection of more than 65,536 bytes on line 4."},
		{`flow after a key starting with ":"`, ": 'q' x: {y: " + text + "}\n", "pnpm-lock.yaml has a flow collection of more than 65,536 bytes on line 1."},
		{`flow after a key holding " #"`, "k\t# c: {y: " + text + "}\n", "pnpm-lock.yaml has a flow collection of more than 65,536 bytes on line 1."},
		{"flow with what follows it on its line", "x: {a: 1} # " + text + "\n", "pnpm-lock.yaml has a flow collection of more than 65,536 bytes on line 1."},
		{"flow after a quoted key", "'x': {y: " + text + "}\n", "pnpm-lock.yaml has a flow collection of more than 65,536 bytes on line 1."},
		{"flow after a document marker", "--- {x: " + text + "}\n", "pnpm-lock.yaml has a flow collection of more than 65,536 bytes on line 1."},
		{"flow never closed", "x: [" + strings.Repeat("a,", 40_000) + "\n", "pnpm-lock.yaml has a flow collection of more than 65,536 bytes on line 1."},
		{"flow of more entries than lines are read", "x: [" + strings.Repeat("a,", 300_001) + "]\n", "pnpm-lock.yaml has a flow collection of more than 65,536 bytes on line 1."},
		{"one flow byte too many", "x: {y: '" + strings.Repeat("a", 65_537-7) + "'}\n", "pnpm-lock.yaml has a flow collection of more than 65,536 bytes on line 1."},
		{"block scalar text", "x: |\n  a\n" + strings.Repeat(" ", 65) + "b\n", "pnpm-lock.yaml is indented deeper than 64 columns on line 3."},
		{"block scalar text 1,000 levels deep", "x: |\n" + stair(999, func(i int) string { return strings.Repeat(" ", i+1) + fmt.Sprintf("k%d\n", i+1) }), "pnpm-lock.yaml is indented deeper than 64 columns on line 66."},
		{"after a blank line and a comment", "x: |\n\n # c\n" + stair(999, func(i int) string { return strings.Repeat(" ", i+1) + fmt.Sprintf("k%d:\n", i+1) }), "pnpm-lock.yaml is indented deeper than 64 columns on line 68."},
		{"block text under 7 levels", stair(6, keys(6)) + "            g: |\n" + strings.Repeat("              "+t95+"\n", 70), fmt.Sprintf(nested, 68)},
		{"plain values under 8 levels", stair(7, keys(7)) + stair(70, func(i int) string { return fmt.Sprintf("              k%d: %s\n", i+1, t95) }), fmt.Sprintf(nested, 68)},
		{"short lines under 8 levels", stair(7, keys(7)) + stair(160_000, func(i int) string { return fmt.Sprintf("              k%d: v\n", i+1) }), fmt.Sprintf(nested, 145_640)},
		// A "- " at its key's column is nested under the key: 14 levels, not 7.
		{"unindented sequences", stair(7, func(i int) string {
			return strings.Repeat(" ", 2*i) + fmt.Sprintf("k%d:\n", i) + strings.Repeat(" ", 2*i) + fmt.Sprintf("- s%d:\n", i)
		}) + stair(45, func(i int) string { return fmt.Sprintf("              v%d: %s\n", i+1, t95) }), fmt.Sprintf(nested, 45)},
		{"one flow entry too many", "x:\n" + strings.Repeat("  - ["+strings.Repeat("a,", 19_999)+"a]\n", 14) + "  - [" + strings.Repeat("a,", 19_984) + "a]\n", "pnpm-lock.yaml has more than 300,000 lines and flow collection entries, the most the scanner reads in a YAML lockfile."},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := decodeYAMLDocuments([]byte(c.yaml), "pnpm-lock.yaml"); err == nil || err.Error() != c.want {
				t.Fatalf("want %q, got %v", c.want, err)
			}
		})
	}
}

func pnpmDeprecated(header, text string) string {
	return "packages:\n\n  a@1.0.0:\n    resolution: {integrity: sha512-AAAA}\n    deprecated: " + header + "\n" + text + "\n  b@1.0.0:\n    resolution: {integrity: sha512-AAAA}\n"
}

func TestYAMLBoundsRead(t *testing.T) {
	brackets := strings.Repeat("{", 70_000)
	for _, c := range []struct {
		name, yaml string
		key        string // "" for packages."a@1.0.0".deprecated
		want       string // the value at key, "" when only the key is checked
	}{
		// Brackets in text are no flow collection.
		{"a plain scalar", "x: b" + brackets + "\n", "x", ""},
		{"a single-quoted scalar", "x: '''" + brackets + "'\n", "x", ""},
		{"a double-quoted scalar", "x: \"\\\"" + brackets + "\"\n", "x", ""},
		{"a comment", "x: 1 # " + brackets + "\n", "x", ""},
		{"a block scalar", "x: |-\n  a {b\n\n    [" + brackets + "\ny: 1\n", "x", ""},
		// pnpm's writers write a "deprecated" message as is: an indentation indicator when it starts with a space, its
		// own indentation inside.
		{"an indentation indicator", "deprecated: |2\n   a\n", "deprecated", " a\n"},
		{"an indicator after newlines", pnpmDeprecated("|2-", "\n\n        newlines then spaces\n"), "", "\n\n  newlines then spaces"},
		{"text less indented than its first line", pnpmDeprecated("|2", "       a\n      b\n                    c\n"), "", " a\nb\n              c\n"},
		{"text deeper than 16 columns", pnpmDeprecated("|-", "      first line\n                 eleven spaces deeper\n"), "", "first line\n           eleven spaces deeper"},
		// From "{" to "}": 65,536 bytes are read.
		{"a flow collection of exactly its limit", "x: {y: '" + strings.Repeat("a", 65_536-7) + "'}\n", "x", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			v, err := decodeYAML([]byte(c.yaml), "pnpm-lock.yaml")
			if err != nil {
				t.Fatal(err)
			}
			if c.key == "" {
				v, c.key = get(get(v, "packages"), "a@1.0.0"), "deprecated"
			}
			if got, ok := get(v, c.key).(string); c.want != "" && (!ok || got != c.want) {
				t.Fatalf("got %q, want %q", got, c.want)
			}
			if get(v, c.key) == nil {
				t.Fatalf("no %s", c.key)
			}
		})
	}
	// 16 lines and 299,984 entries (every "[" and ","): exactly the 300,000 read.
	exact := "x:\n" + strings.Repeat("  - ["+strings.Repeat("a,", 19_999)+"a]\n", 14) + "  - [" + strings.Repeat("a,", 19_983) + "a]\n"
	if err := assertYAMLBounds(exact, "pnpm-lock.yaml"); err != nil {
		t.Fatal(err)
	}
}

// Lockfiles never write anchors or aliases: every one is refused before parsing, in and outside flow collections, like
// the engine. A scalar alias repeated its bytes (60 KB 19,000 times in 1.1 MB took 1.1 GB) and nested ones ("billion
// laughs") expanded to billions of values; "&" and "*" inside text still read.
func TestYAMLAnchorsAndAliasesAreRefused(t *testing.T) {
	laughs := "x: [&l0 [x, x, x, x, x, x, x, x, x, x]"
	for i := 1; i <= 8; i++ {
		laughs += fmt.Sprintf(", &l%d [%s]", i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*l%d, ", i-1), 10), ", "))
	}
	for yaml, want := range map[string]string{
		"x: {a: &v 1.0.0, b: *v}\n":  "an anchor or a tag on line 1",
		"x: [1]\ny: {b: *v}\n":       "an alias on line 2",
		"x: 1\ny: *v\n":              "an alias on line 2",
		"x:\n  - *v\n":               "an alias on line 2",
		laughs + "]\n":               "an anchor or a tag on line 1",
		"x: [a&b, c*d]\ny: e&f *g\n": "",
		// ":" inside a flow's text is no indicator: what follows is text too, as in the engine.
		"x: {b: https://h:*p@x/y, c: https://h/x#y:&z}\ny: [a:*b]\n": "",
		"x:\n  ? &k lodash\n  : 1.0.0\n":                             `a complex mapping key ("? ") on line 2`,
	} {
		_, err := decodeYAML([]byte(yaml), "pnpm-lock.yaml")
		if want == "" && err != nil || want != "" && (err == nil || err.Error() != "pnpm-lock.yaml has "+want+", which no lockfile writes.") {
			t.Errorf("%.40q: %v, want %q", yaml, err, want)
		}
	}
}

// What the engine's parser does with merge keys, keys that aren't strings and the lines of a later document (each case
// compared with the engine on 2026-12-11).
// What the line scan lets through (a tag before an anchor in a flow) is refused while reading, never expanded.
func TestYAMLAnchorsPastTheScanAreRefused(t *testing.T) {
	for _, yaml := range []string{"z: [!!str &x v]\n", "z: {a: !!str &x v}\n"} {
		if _, err := decodeYAML([]byte(yaml), "pnpm-lock.yaml"); err == nil || !strings.Contains(err.Error(), "an anchor on line 1") {
			t.Errorf("%q: %v", yaml, err)
		}
	}
}

func TestYAMLReadLikeTheEngine(t *testing.T) {
	const h = "lockfileVersion: '9.0'\n"
	for _, c := range []struct{ yaml, want string }{
		// Digits past int64 stay a string, a key's too (no "Numeric keys" error), without a "+".
		{"a:\n  99999999999999999999: x\n  b: +99999999999999999999\n  c: [-99999999999999999999]\n", `{"a":{"99999999999999999999":"x","b":"99999999999999999999","c":["-99999999999999999999"]}}`},
		{"a: {99999999999999999999: x}\n", `{"a":{"99999999999999999999":"x"}}`},
		// A merge key unions a map (the mapping's own keys win), or a list of maps in turn; later keys may repeat one.
		{"a:\n  dev: true\n  <<: {dev: false, optional: true}\n", `{"a":{"dev":true,"optional":true}}`},
		{"a:\n  <<: [{dev: true}, {dev: false, optional: true}]\n", `{"a":{"dev":true,"optional":true}}`},
		{"a:\n  '<<': {dev: true}\n  dev: false\n", `{"a":{"dev":false}}`},
		{"a: {<<: {dev: true}, dev: false, dev: true}\n", `{"a":{"dev":true}}`},
		{"a:\n  <<: {0: {dev: true}}\n", `{"a":{"dev":true}}`}, // PHP's isset($parsed[0]): a list
		{"<<: {lockfileVersion: '9.0'}\n", `{"lockfileVersion":"9.0"}`},
		// A flow key that resolves to an integer stays as written; a block one is the integer.
		{"a: {0x1A: 1}\nb:\n  0x1A: 1\n", `{"a":{"0x1A":1},"b":{"26":1}}`},
		// "?" inside a flow's text is text (a tarball URL with a query), as in the engine.
		{"a: {tarball: https://x/a?b=1}\nb: [x?y, z?]\nc: {k?: v}\n", `{"a":{"tarball":"https://x/a?b=1"},"b":["x?y","z?"],"c":{"k?":"v"}}`},
		// Underscored digits read without the underscores, past int64 as a string; a flow key stays as written.
		{"a:\n  b: 1_000\n  c: 99_999_999_999_999_999_999\n  d: -99_999_999_999_999_999_999\n  e: [99_999_999_999_999_999_999]\n  f: {g: 1_0}\n  99_999_999_999_999_999_999: x\n  1_000: y\n", `{"a":{"1000":"y","99999999999999999999":"x","b":1000,"c":"99999999999999999999","d":"-99999999999999999999","e":["99999999999999999999"],"f":{"g":10}}}`},
		{"a: {99_999_999_999_999_999_999: x, +99_999_999_999_999_999_999: y, 1_0: z}\nb: [+9_9999999999999999999, 99_999_999_999_999_999_999_]\n", `{"a":{"+99_999_999_999_999_999_999":"y","1_0":"z","99_999_999_999_999_999_999":"x"},"b":["99999999999999999999","99999999999999999999"]}`},
	} {
		got, err := decodeYAML([]byte(c.yaml), "x")
		if err != nil {
			t.Fatalf("%q: %v", c.yaml, err)
		}
		if b, _ := json.Marshal(plain(got)); string(b) != c.want {
			t.Errorf("%q: got %s, want %s", c.yaml, b, c.want)
		}
	}
	for _, c := range []struct{ yaml, want string }{
		{h + "packages:\n  1.5: {}\n", "Numeric keys are not supported. Quote your evaluable mapping keys instead at line 3"},
		{h + "packages:\n  true: {}\n", "Non-string keys are not supported. Quote your evaluable mapping keys instead at line 3"},
		{h + "packages:\n  ~: {}\n", "Non-string keys are not supported"},
		{h + "packages: {1.5: {}}\n", "Implicit casting of incompatible mapping keys to strings is not supported"},
		{h + "packages: {~: {}}\n", "Implicit casting of incompatible mapping keys to strings is not supported"},
		{h + "packages:\n  a@1.0.0:\n    <<: x\n", "YAML merge keys used with a scalar value instead of an array at line 4"},
		{h + "packages:\n  a@1.0.0:\n    <<: [{dev: true}, x]\n", "Merge items must be arrays at line 4"},
		// Lines are the file's, in a later document too.
		{h + "packages:\n  a@1.0.0: {}\n---\n" + h + "packages:\n  b@1.0.0: {}\n  b@1.0.0: {}\n", `duplicate key "b@1.0.0" on line 8`},
		{h + "packages:\n  a@1.0.0: {}\n\n\n---\n\n" + h + "packages:\n  b: {}\n  b: {}\n", `duplicate key "b" on line 11`},
		{"# c\n\n---\n" + h + "packages:\n  b: {}\n  b: {}\n", `duplicate key "b" on line 7`},
		{h + "packages:\n  a@1.0.0: {}\n---\n" + h + "packages:\n\tb@1.0.0: {}\n", "yaml: line 7:"},
		{h + "packages: {}\n---\n" + h + "packages:\n  1.5: {}\n", "at line 6"},
	} {
		_, err := decodeYAMLDocuments([]byte(c.yaml), "pnpm-lock.yaml")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: want %q, got %v", c.yaml, c.want, err)
		}
	}
}
