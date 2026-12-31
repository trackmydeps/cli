package vcpkg

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The web app's cases (cve-monitor/web/backend/tests/Fixtures/vcpkg): both readers give the same answer.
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
		dir := filepath.Join("testdata", filepath.FromSlash(c.Dir))
		manifest, err := os.ReadFile(filepath.Join(dir, Manifest))
		if err != nil {
			t.Fatal(err)
		}
		configuration, err := os.ReadFile(filepath.Join(dir, Configuration))
		if errors.Is(err, fs.ErrNotExist) {
			configuration, err = nil, nil
		}
		if err != nil {
			t.Fatal(err)
		}
		if got := Packages(manifest, configuration); !reflect.DeepEqual(got, c.Expected) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.Name, got, c.Expected)
		}
	}
}

// What PHP's json_decode makes of odd values.
func TestJSONLikePHP(t *testing.T) {
	for in, want := range map[string]int{
		`{"dependencies": null}`:          0,
		`{"dependencies": {}}`:            0,
		`[]`:                              0,
		`{"dependencies": {"a": "zlib"}}`: -1,
		`{"dependencies": "zlib"}`:        -1,
		`"zlib"`:                          -1,
		"{\"dependencies\": [\"\xff\"]}":  -1,
	} {
		got := Packages([]byte(in), nil)
		if want < 0 && (len(got) != 1 || got[0].UncheckedReason != reasonMalformed) || want >= 0 && len(got) != want {
			t.Errorf("%s: got %+v", in, got)
		}
	}
}

// Features are read in the file's order (a decoded map has none), shaped as PHP's json_decode reads them; the
// web's VcpkgDeps gives the same names (compared on 2026-12-11).
func TestFeaturesLikePHP(t *testing.T) {
	const b = `"builtin-baseline": "3426db05b996481ca31e95fff3734cf23e0f51bc"`
	for in, want := range map[string][]string{
		`{` + b + `, "features": {"z": {"dependencies": ["zlib"]}, "a": {"dependencies": ["abseil"]}, "m": {"dependencies": ["mbedtls"]}}}`: {"zlib", "abseil", "mbedtls"},
		// A repeated key keeps its first place and its last value.
		`{` + b + `, "features": {"z": {"dependencies": ["zlib"]}, "a": {"dependencies": ["abseil"]}, "z": {"dependencies": ["zstd"]}}}`: {"zstd", "abseil"},
		`{` + b + `, "features": {"x": {"dependencies": ["one"]}}, "features": {"y": {"dependencies": ["two"]}}}`:                        {"two"},
		`{` + b + `, "features": {"a": ["zlib"]}, "dependencies": ["fmt"]}`:                                                              {"fmt"},
		`{` + b + `, "features": {"a": {"dependencies": null}}, "name": "App", "dependencies": ["app", "zlib"]}`:                         {"zlib"},
		`{` + b + `, "features": []}`:                                {},
		`{"features": [{"dependencies": ["zlib"]}]}`:                 {Manifest},
		`{"features": "x"}`:                                          {Manifest},
		`{"features": {"a": null}}`:                                  {Manifest},
		`{"features": {"a": {"dependencies": {"x": 1}}}}`:            {Manifest},
		`{` + b + `, "features": {"0": {"dependencies": ["zlib"]}}}`: {Manifest}, // PHP's list
		`{` + b + `, "features": {"1": {"dependencies": ["zlib"]}}}`: {"zlib"},
	} {
		names := []string{}
		for _, p := range Packages([]byte(in), nil) {
			names = append(names, p.Name)
		}
		if !reflect.DeepEqual(names, want) {
			t.Errorf("%s: got %v, want %v", in, names, want)
		}
	}
}
