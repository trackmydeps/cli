package submodule

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// The web app's cases (cve-monitor/web/backend/tests/Fixtures/gitmodules): both parsers give the same answer.
func TestParseLikeTheWebApp(t *testing.T) {
	var cases []struct {
		Name     string      `json:"name"`
		File     string      `json:"file"`
		Base     string      `json:"base"`
		Expected []Submodule `json:"expected"`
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
		content, err := os.ReadFile("testdata/" + c.File)
		if err != nil {
			t.Fatal(err)
		}
		if got := Parse(content, c.Base); !reflect.DeepEqual(got, c.Expected) {
			t.Errorf("%s: got %+v, want %+v", c.Name, got, c.Expected)
		}
	}
}

// The web app's name cases (testdata/names.json): one repository, one package name.
func TestNameLikeTheWebApp(t *testing.T) {
	var cases []struct {
		URL  string `json:"url"`
		Name string `json:"name"`
	}
	raw, err := os.ReadFile("testdata/names.json")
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
		if got := normalize(c.URL); got != c.Name {
			t.Errorf("Name(%q) = %q, want %q", c.URL, got, c.Name)
		}
	}
}

func TestOneRepositoryIsOnePackageWhateverTheSpelling(t *testing.T) {
	for a, b := range map[string]string{
		"https://github.com/Mbed-TLS/mbedtls":  "https://github.com/mbed-tls/mbedtls",
		"git@github.com:madler/zlib":           "https://github.com/madler/zlib",
		"ssh://git@github.com/madler/zlib.git": "https://github.com/madler/zlib",
	} {
		if Name(a) != Name(b) || Name(b) != b {
			t.Errorf("Name(%q) = %q, Name(%q) = %q: want both %q", a, Name(a), b, Name(b), b)
		}
	}
}

func TestZlibWithOrWithoutDotGitIsOnePackage(t *testing.T) {
	got := Parse([]byte("[submodule \"a\"]\n\tpath = a\n\turl = https://github.com/madler/zlib.git\n[submodule \"b\"]\n\tpath = b\n\turl = https://github.com/madler/zlib\n"), "")
	if len(got) != 2 || got[0].URL != "https://github.com/madler/zlib" || got[1].URL != got[0].URL {
		t.Errorf("got %+v, want madler/zlib twice under one name", got)
	}
}

// Indexes written by git itself: v2 (default), v3 (an extended flag, skip-worktree) and v4 (prefix-compressed paths).
func TestGitlinksOfEachIndexVersion(t *testing.T) {
	want := map[string]string{
		"Extern/openssl": "fd78df59b0f656aefe96e39533130454aa957c00",
		"Extern/zlib":    "cacf7f1d4e3d44d871b605da3b647f07d718623f",
	}
	for _, name := range []string{"index-v2", "index-v3", "index-v4"} {
		index, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Gitlinks(index)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
	}
}

func TestGitlinksRefusesWhatIsNoIndex(t *testing.T) {
	index, err := os.ReadFile("testdata/index-v2")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{nil, []byte("not an index"), index[:100]} {
		if _, err := Gitlinks(bad); err == nil {
			t.Errorf("no error for %d bytes", len(bad))
		}
	}
}

// Crafted or cut index files are an error, never a panic: a negative strip length, extended flags at the very end.
func TestGitlinksOnDamagedIndexes(t *testing.T) {
	header := "DIRC\x00\x00\x00\x04\x00\x00\x00\x01"
	entry := make([]byte, 62)
	extended := append(make([]byte, 60), 0x40, 0)
	for _, index := range []string{
		header + string(entry) + "\xff\xff\xff\xff\xff\xff\xff\xff\x7fx\x00",
		header + string(extended), header + string(extended) + "\x00", header + string(entry), header,
	} {
		if got, err := Gitlinks([]byte(index)); err == nil {
			t.Errorf("%q: %v", index, got)
		}
	}
}
