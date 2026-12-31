package lockfile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"strings"
	"testing"
	"time"
)

type parityCase struct {
	Name     string            `json:"name"`
	Lockfile string            `json:"lockfile"`
	Manifest *string           `json:"manifest"`
	Filename string            `json:"filename"` // the engine's name for it, when not the base name
	Includes map[string]string `json:"includes"` // include path => testdata file
}

// TestEngineParity: every case gives byte for byte the engine's answer (testdata/golden, see testdata/README.md).
func TestEngineParity(t *testing.T) {
	var cases []parityCase
	if err := json.Unmarshal(read(t, "cases.json"), &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			var manifest []byte
			if c.Manifest != nil {
				manifest = read(t, *c.Manifest)
			}
			golden := read(t, "golden/"+c.Name+".json")
			filename := c.Filename
			if filename == "" {
				filename = path.Base(c.Lockfile)
			}
			includes := map[string][]byte{}
			for p, file := range c.Includes {
				includes[p] = read(t, file)
			}
			packages, err := Parse(filename, read(t, c.Lockfile), manifest, includes)

			var want struct{ Error string }
			if json.Unmarshal(golden, &want) == nil && want.Error != "" {
				if err == nil {
					t.Fatalf("want error %q, got none", want.Error)
				}
				// Syntax error details come from different decoders; the documented prefix matches.
				if prefix, _, found := strings.Cut(want.Error, " is not valid "); found {
					if !strings.HasPrefix(err.Error(), prefix+" is not valid ") {
						t.Fatalf("want error starting %q, got %q", prefix+" is not valid ", err)
					}
					return
				}
				if err.Error() != want.Error {
					t.Fatalf("want error %q, got %q", want.Error, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			enc := json.NewEncoder(&got)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "    ")
			if packages == nil {
				packages = []Package{}
			}
			if err := enc.Encode(packages); err != nil {
				t.Fatal(err)
			}
			if got.String() != string(golden) {
				t.Fatalf("differs from the engine:\n got: %s\nwant: %s", got.String(), golden)
			}
		})
	}
}

func TestPHPConversions(t *testing.T) {
	for f, want := range map[float64]string{1.10: "1.1", 6.0: "6", 0.1 + 0.2: "0.3", 1e25: "1.0E+25", 1.5e-7: "1.5E-7", 123456789012345678.0: "1.2345678901235E+17", 4.17: "4.17"} {
		if got := phpFloat(f); got != want {
			t.Errorf("phpFloat(%v) = %q, want %q", f, got, want)
		}
	}
	for s, want := range map[string]int64{"9.0": 9, "6": 6, " 6.1": 6, "abc": 0, "5.4": 5, "1e1": 10} {
		if got := phpInt(s); got != want {
			t.Errorf("phpInt(%q) = %d, want %d", s, got, want)
		}
	}
}

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestRequirementsIncludesIgnoreTheByteOrderMark: discovery reads the "-r" lines of the raw file, before Parse strips it.
func TestRequirementsIncludesIgnoreTheByteOrderMark(t *testing.T) {
	refs := RequirementsIncludes([]byte("\xEF\xBB\xBF-r common.txt\nflask==1.0\n"))
	if len(refs) != 1 || refs[0] != "common.txt" {
		t.Fatalf("got %q, want [common.txt]", refs)
	}
}

// TestManyVersionsOfOneNameResolveByKey: references are looked up by key, not by searching every locked version of
// their name (security audit #19: a 3.8 MB Cargo.lock held the engine for its whole scan limit). Timed against a file
// of the same size that a search answers at once (references to the first version, names locked once), so a slow
// machine slows both.
func TestManyVersionsOfOneNameResolveByKey(t *testing.T) {
	const versions, references, yarnEntries = 15_000, 30_000, 15_000 // yarn: quadratic in entries alone, within maxPackages
	lock := func(n int, entry func(int) string, head, reference, tail string) []byte {
		var b strings.Builder
		for i := range n {
			b.WriteString(entry(i))
		}
		b.WriteString(head)
		for range references {
			b.WriteString(reference)
		}
		b.WriteString(tail)
		return []byte(b.String())
	}
	cargo := func(i int) string {
		return fmt.Sprintf("[[package]]\nname = \"x\"\nversion = \"0.0.%d\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n", i)
	}
	cargoRoot := "[[package]]\nname = \"root\"\nversion = \"0.1.0\"\ndependencies = [\n"
	uv := func(i int) string {
		return fmt.Sprintf("[[package]]\nname = \"x\"\nversion = \"0.0.%d\"\nsource = { registry = \"https://pypi.org/simple\" }\n", i)
	}
	uvRoot := "[[package]]\nname = \"root\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\ndependencies = [\n"
	for _, c := range []struct {
		filename       string
		packages       int
		baseline, slow []byte
	}{
		{"Cargo.lock", versions, lock(versions, cargo, cargoRoot, " \"x 0.0.0\",\n", "]\n"), lock(versions, cargo, cargoRoot, " \"x 9.9.9\",\n", "]\n")},
		{"uv.lock", versions, lock(versions, uv, uvRoot, " { name = \"x\", version = \"0.0.0\" },\n", "]\n"), lock(versions, uv, uvRoot, " { name = \"x\", version = \"9.9.9\" },\n", "]\n")},
		{"yarn.lock", yarnEntries, lock(yarnEntries, func(i int) string { return fmt.Sprintf("\"x%d@0.0.%d\":\n  version \"0.0.%d\"\n", i, i, i) }, "", "", ""),
			lock(yarnEntries, func(i int) string { return fmt.Sprintf("\"x@0.0.%d\":\n  version \"0.0.%d\"\n", i, i) }, "", "", "")},
	} {
		t.Run(c.filename, func(t *testing.T) {
			parse := func(content []byte) time.Duration {
				start := time.Now()
				packages, err := Parse(c.filename, content, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				if len(packages) != c.packages {
					t.Fatalf("got %d packages, want %d", len(packages), c.packages)
				}
				return time.Since(start)
			}
			// The faster of two baseline runs: TOML decoding swings uv's baseline between 1 and 4.5 s,
			// and 3x a slow one let the quadratic version through once.
			baseline, slow := min(parse(c.baseline), parse(c.baseline)), parse(c.slow)
			t.Logf("%s, baseline %s", slow, baseline)
			if slow > 2*baseline+time.Second {
				t.Fatalf("took %s, %s for a file of the same size whose references resolve at once", slow, baseline)
			}
		})
	}
}

// TestYAMLDocumentMarkers: the engine's testYamlDocumentMarkers. Markers are lines starting with "---" and then a
// space, a tab or their end; a prefix of comments and an empty last document are no documents.
func TestYAMLDocumentMarkers(t *testing.T) {
	for _, c := range []struct{ yaml, want string }{
		{"a: |\n  ---\n  b\n", `[{"a":"---\nb\n"}]`}, // indented in a block scalar
		{"a: '--- b'\n", `[{"a":"--- b"}]`},
		{"# comment\n---\na: 1\n", `[{"a":1}]`},
		{"--- # one\na: 1\n---\t\nb: ---x\n", `[{"a":1},{"b":"---x"}]`},
		{"a: 1\r\n---\r\nb: 2\r\n", `[{"a":1},{"b":2}]`},
		{"%YAML 1.2\n# one\n\n---\na: 1\n---\nb: 2\n--- # end\n\n", `[{"a":1},{"b":2}]`},
	} {
		documents, err := decodeYAMLDocuments([]byte(c.yaml), "x")
		if err != nil {
			t.Fatalf("%q: %v", c.yaml, err)
		}
		got, _ := json.Marshal(plain(documents))
		if string(got) != c.want {
			t.Errorf("%q: got %s, want %s", c.yaml, got, c.want)
		}
	}
	if _, err := decodeYAML([]byte("a: 1\n---\nb: 2\n"), "x"); err == nil {
		t.Error("one document is read where two are refused")
	}
}

// plain turns decoded objects into maps, for comparing as JSON.
func plain(v any) any {
	switch v := v.(type) {
	case *object:
		m := map[string]any{}
		for _, k := range v.keys {
			m[k] = plain(v.values[k])
		}
		return m
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = plain(item)
		}
		return out
	}
	return v
}
