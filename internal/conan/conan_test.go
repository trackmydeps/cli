package conan

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"testing"
)

// The web app's cases (cve-monitor/web/backend/tests/Fixtures/conan): both readers give the same answer.
func TestReadLikeTheWebApp(t *testing.T) {
	var cases []struct {
		Name     string    `json:"name"`
		File     string    `json:"file"`
		Expected []Package `json:"expected"`
	}
	raw, err := os.ReadFile("testdata/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range cases {
		content, err := os.ReadFile(filepath.Join("testdata", filepath.FromSlash(c.File)))
		if err != nil {
			t.Fatal(err)
		}
		if got := Packages(path.Base(c.File), content); !reflect.DeepEqual(got, c.Expected) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.Name, got, c.Expected)
		}
	}
}

func TestReferences(t *testing.T) {
	for in, want := range map[string][2]string{
		"zlib/1.3.1#b3b5b5d1%1700000000.1:abcdef": {"zlib", "1.3.1"},
		" poco/1.12.4@user/stable ":               {"poco", "1.12.4"},
		"openssl/[>=1.1 <4]":                      {"openssl", "[>=1.1 <4]"},
		"zlib/1\x0B2":                             {}, // PCRE's \s has \v
		"override":                                {},
		"Boost/1.60.0@lasote/stable":              {"boost", "1.60.0"}, // Conan 1 allowed upper case
		"zlib/":                                   {},
	} {
		name, version, _ := Ref(in)
		if got := [2]string{name, version}; got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// The literal scan stands in for the PHP's lookbehind regex.
func TestLiterals(t *testing.T) {
	for in, want := range map[string][]string{
		`("a/1", 'b/2')`:    {`"a/1"`, `'b/2'`},
		`[r"a/1",]`:         {`r"a/1"`},
		`f"a/{v}"`:          nil,
		`"a/1", other`:      nil,
		`br"a/1"`:           nil,
		`"a\"b"`:            nil,
		"(\n  \"a/1\"\x0B)": {`"a/1"`},
	} {
		if got := literals(in); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %q, want %q", in, got, want)
		}
	}
}
