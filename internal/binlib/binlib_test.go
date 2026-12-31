package binlib_test

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/trackmydeps/cli/internal/binlib"
	"github.com/trackmydeps/cli/internal/discover"
)

var update = flag.Bool("update", false, "write the results into testdata/cases.json (review the diff)")

type testCase struct {
	Name     string            `json:"name"`
	Files    map[string]string `json:"files"` // path in the tree => file of testdata/real ("../pe/x.dll": a generated PE file)
	Write    map[string]string `json:"write,omitempty"`
	Expected []binlib.Folder   `json:"expected"`
}

// TestCases lays out real (trimmed) libraries and runs the walk and the scan over them (testdata/README.md).
func TestCases(t *testing.T) {
	raw, err := os.ReadFile("testdata/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []testCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for i, c := range cases {
		root := t.TempDir()
		for rel, src := range c.Files {
			content, err := os.ReadFile(filepath.Join("testdata/real", src))
			if err != nil {
				t.Fatal(err)
			}
			write(t, root, rel, content)
		}
		for rel, content := range c.Write {
			write(t, root, rel, []byte(content))
		}
		files, headers, _, err := discover.Binaries(root, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := binlib.Scan(root, files, headers)
		if err != nil {
			t.Fatal(err)
		}
		if got == nil {
			got = []binlib.Folder{}
		}
		if *update {
			cases[i].Expected = got
			continue
		}
		if !reflect.DeepEqual(got, c.Expected) {
			g, _ := json.MarshalIndent(got, "", "  ")
			t.Errorf("%s:\n%s", c.Name, g)
		}
	}
	if *update {
		out, _ := json.MarshalIndent(cases, "", "  ")
		if err := os.WriteFile("testdata/cases.json", append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func write(t *testing.T, root, rel string, content []byte) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, content, 0o644); err != nil {
		t.Fatal(err)
	}
}

// A library that is a link out of the root (swapped in after the walk saw a regular file) is never read.
func TestScanDoesNotFollowALinkOutOfTheRoot(t *testing.T) {
	dll, err := filepath.Abs("testdata/pe/zlib1.dll")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Symlink(dll, filepath.Join(root, "zlib1.dll")); err != nil {
		t.Fatal(err)
	}
	if got, err := binlib.Scan(root, []string{"zlib1.dll"}, nil); err != nil || len(got) != 1 || len(got[0].Packages) != 1 || got[0].Packages[0].UncheckedReason != binlib.Unreadable {
		t.Fatalf("read through the link: %+v", got)
	}
}
