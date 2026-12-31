package meson

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The web app's cases (cve-monitor/web/backend/tests/Fixtures/meson): both readers give the same answer.
func TestReadLikeTheWebApp(t *testing.T) {
	var cases []struct {
		Name     string    `json:"name"`
		Dir      string    `json:"dir"`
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
		if got := Packages(read(t, c.Dir)); !reflect.DeepEqual(got, c.Expected) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.Name, got, c.Expected)
		}
	}
}

// The first stage is all the second needs, so it can be cached; it keeps only the keys the second reads.
func TestWrapsSurviveAJSONRoundTrip(t *testing.T) {
	files := read(t, "edge")
	raw, err := json.Marshal(files)
	if err != nil {
		t.Fatal(err)
	}
	var cached map[string]Wrap
	if err := json.Unmarshal(raw, &cached); err != nil {
		t.Fatal(err)
	}
	if got, want := Packages(cached), Packages(files); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	want := Wrap{Type: "git", Values: map[string]string{"revision": "10.2.1", "url": "https://user:token@github.com/fmtlib/fmt.git"}}
	if got := files["subprojects/credentials.wrap"]; !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v (never push-url)", got, want)
	}
}

// Map iteration is random: every run must give the same answer.
func TestTheOrderOfTheFilesDoesNotMatter(t *testing.T) {
	files := read(t, "edge")
	want := Packages(files)
	for range 20 {
		if got := Packages(files); !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	}
}

// read runs Read over every wrap under testdata/dir, keyed by the path relative to dir.
func read(t *testing.T, dir string) map[string]Wrap {
	t.Helper()
	root := filepath.Join("testdata", dir)
	files := map[string]Wrap{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || !IsWrap(filepath.ToSlash(rel)) {
			return err
		}
		content, err := os.ReadFile(path)
		files[filepath.ToSlash(rel)] = Read(content)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}
