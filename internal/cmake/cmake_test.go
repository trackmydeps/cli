package cmake

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The web app's cases (cve-monitor/web/backend/tests/Fixtures/cmake): both parsers give the same answer.
func TestParseLikeTheWebApp(t *testing.T) {
	var cases []struct {
		Name     string    `json:"name"`
		Dir      string    `json:"dir"`
		Base     string    `json:"base"`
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
		if got := Packages(read(t, c.Dir), c.Base); !reflect.DeepEqual(got, c.Expected) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.Name, got, c.Expected)
		}
	}
}

// The first stage is all the second needs, so it can be cached.
func TestCommandsSurviveAJSONRoundTrip(t *testing.T) {
	files := read(t, "edge")
	raw, err := json.Marshal(files)
	if err != nil {
		t.Fatal(err)
	}
	var cached map[string][]Command
	if err := json.Unmarshal(raw, &cached); err != nil {
		t.Fatal(err)
	}
	if got, want := Packages(cached, ""), Packages(files, ""); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	// A set() keeps three arguments.
	if got, want := files["CMakeLists.txt"][3], (Command{"set", []string{"SPDLOG_TAG", "v1.14.1", "CACHE"}, false}); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// Map iteration is random: every run must give the same answer.
func TestTheOrderOfTheFilesDoesNotMatter(t *testing.T) {
	files := read(t, "edge")
	want := Packages(files, "")
	for range 20 {
		if got := Packages(files, ""); !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	}
}

func TestArchiveURLs(t *testing.T) {
	for url, want := range map[string][2]string{
		"https://github.com/madler/zlib/releases/download/v1.3.1/zlib-1.3.1.tar.xz": {"https://github.com/madler/zlib", "v1.3.1"},
		"https://codeload.github.com/a/b/zip/refs/heads/dev":                        {"https://github.com/a/b", "refs/heads/dev"},
		"https://gitlab.com/libeigen/eigen/-/archive/3.4.0/eigen-3.4.0.tar.gz":      {"https://gitlab.com/libeigen/eigen", "3.4.0"},
		"https://user:token@github.com/a/b/archive/v1.zip":                          {"https://github.com/a/b", "v1"},
	} {
		if repo, ref, ok := Archive(url); !ok || repo != want[0] || ref != want[1] {
			t.Errorf("%s: got %q %q %v, want %q", url, repo, ref, ok, want)
		}
	}
	for _, url := range []string{"https://github.com/a/b/blob/v1/README.md", "https://zlib.net/zlib-1.3.1.tar.gz"} {
		if repo, ref, ok := Archive(url); ok {
			t.Errorf("%s: got %q %q, want none", url, repo, ref)
		}
	}
}

// read runs Commands over every file under testdata/dir, keyed by the path relative to dir.
func read(t *testing.T, dir string) map[string][]Command {
	t.Helper()
	root := filepath.Join("testdata", dir)
	files := map[string][]Command{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		files[filepath.ToSlash(rel)] = commandsOf(content)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestALongIdentifierRunIsReadInLinearTime(t *testing.T) {
	// Reading each offset of the run again took 9 s for these 128 KB (quadratic, a 5 MB file took hours), and so did
	// walking the blanks after an identifier from each of them.
	for name, run := range map[string]string{"letters": strings.Repeat("a", 128*1024), "spaces": "a" + strings.Repeat(" ", 128*1024), "tabs": "a" + strings.Repeat("\t", 128*1024)} {
		content := run + "\nFetchContent_Declare(x GIT_REPOSITORY https://github.com/a/b GIT_TAG v1.0)\n"

		start := time.Now()
		commands := commandsOf([]byte(content))

		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Errorf("%s: took %s", name, elapsed)
		}
		if want := []Command{{"fetchcontent_declare", []string{"x", "GIT_REPOSITORY", "https://github.com/a/b", "GIT_TAG", "v1.0"}, false}}; !reflect.DeepEqual(commands, want) {
			t.Errorf("%s: got %+v, want %+v", name, commands, want)
		}
	}
	// A command starts after a digit, never inside a word.
	if got, want := commandsOf([]byte("xset(a) x_set y set_ 9set(b c)")), []Command{{"set", []string{"b", "c"}, false}}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestReferencesAddAtMostTheBudgetToAProject(t *testing.T) {
	// Each declaration naming one 60 KB variable kept 60 KB of package name: 10,000 of them 600 MB.
	var b strings.Builder
	b.WriteString("set(A " + strings.Repeat("a", 60*1024) + ")\n")
	for i := range 2_000 {
		fmt.Fprintf(&b, "FetchContent_Declare(x GIT_REPOSITORY https://h/${A}/%d GIT_TAG v)\n", i)
	}
	files := map[string][]Command{"CMakeLists.txt": commandsOf([]byte(b.String()))}

	var packages []Package
	allocated := allocations(func() { packages = Packages(files, "") })

	// The 17 names it resolves take about 50 MB under -race; without the budget 2,000 took 1.6 GB.
	if allocated > 256<<20 {
		t.Errorf("allocated %d MB", allocated>>20)
	}
	resolved := 0
	for _, p := range packages {
		if p.UncheckedReason == "" {
			resolved++
		}
	}
	if resolved != 17 { // 1 MB / 60 KB
		t.Errorf("%d resolved, want 17", resolved)
	}
	// The rest are unchecked, never clean.
	if got, want := packages[len(packages)-1], (Package{Name: "x", Path: "CMakeLists.txt", Declaration: "GIT_TAG", UncheckedReason: reasonVariable}); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	// Only what references add counts.
	long := strings.Repeat("l", 70_000)
	got := Packages(map[string][]Command{"CMakeLists.txt": commandsOf([]byte("set(B b)\nFetchContent_Declare(x GIT_REPOSITORY https://h/" + long + "${B} GIT_TAG v)\n"))}, "")
	if got[0].Name != "https://h/"+long+"b" {
		t.Errorf("got %+v", got[0])
	}
}

func TestAValueOverTheBoundIsNeverBuilt(t *testing.T) {
	// Building each value before checking its length took 2 MB per declaration.
	var b strings.Builder
	b.WriteString("set(A " + strings.Repeat("a", 1024*1024) + ")\nset(C " + strings.Repeat("c", 100*1024) + ")\n")
	b.WriteString("FetchContent_Declare(c GIT_REPOSITORY https://h/c GIT_TAG ${C})\n")
	for i := range 100 {
		fmt.Fprintf(&b, "FetchContent_Declare(x%d GIT_REPOSITORY https://h/x%d GIT_TAG ${A}${A})\n", i, i)
	}
	b.WriteString("set(V v1.0)\nFetchContent_Declare(v GIT_REPOSITORY https://h/v GIT_TAG ${V})\n")
	files := map[string][]Command{"CMakeLists.txt": commandsOf([]byte(b.String()))}

	var packages []Package
	allocated := allocations(func() { packages = Packages(files, "") })

	if allocated > 32<<20 {
		t.Errorf("allocated %d MB", allocated>>20)
	}
	// 100 KB is past the 64 KB a value may grow, though within the budget.
	if got, want := packages[0], (Package{Name: "https://h/c", Version: "${C}", Path: "CMakeLists.txt", Declaration: "GIT_TAG", UncheckedReason: reasonVariable}); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	// Failed values are charged what they built: the budget is spent before ${V}.
	unchecked := 0
	for _, p := range packages {
		if p.UncheckedReason == reasonVariable {
			unchecked++
		}
	}
	if unchecked != 102 {
		t.Errorf("%d unchecked, want 102", unchecked)
	}
}

func TestAnArchiveURLWithAReferenceLeftIsUnresolved(t *testing.T) {
	content := "set(A " + strings.Repeat("a", 40_000) + ")\n" +
		"FetchContent_Declare(big URL https://github.com/a/${A}${A}/archive/v1.tar.gz)\n" +
		"FetchContent_Declare(undefined URL https://github.com/a/${UNDEF}/archive/v1.tar.gz)\n" +
		"FetchContent_Declare(ref URL https://github.com/a/b/archive/${UNDEF}.tar.gz)\n"

	got := Packages(map[string][]Command{"CMakeLists.txt": commandsOf([]byte(content))}, "")

	want := []Package{
		{Name: "big", Path: "CMakeLists.txt", Declaration: "URL", UncheckedReason: reasonVariable},
		{Name: "undefined", Path: "CMakeLists.txt", Declaration: "URL", UncheckedReason: reasonVariable},
		{Name: "https://github.com/a/b", Version: "${UNDEF}", Path: "CMakeLists.txt", Declaration: "URL", UncheckedReason: reasonVariable},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestAValueThatExpandsPastTheBoundIsUnresolved(t *testing.T) {
	// 12,000 references to a 48 KB variable asked for 576 MB.
	refs := strings.Repeat("${A}", 2_000)
	content := "set(A " + strings.Repeat("a", 48*1024) + ")\nset(B " + strings.Repeat("b", 1000) + ")\n" +
		"FetchContent_Declare(x GIT_REPOSITORY https://github.com/a/x GIT_TAG \"" + refs + "\")\n" +
		"FetchContent_Declare(y GIT_REPOSITORY https://github.com/a/y GIT_TAG ${B})\n"
	files := map[string][]Command{"CMakeLists.txt": commandsOf([]byte(content))}

	var packages []Package
	allocated := allocations(func() { packages = Packages(files, "") })

	if allocated > 64<<20 {
		t.Errorf("allocated %d MB", allocated>>20)
	}
	// A value within the bound still resolves.
	want := []Package{
		{Name: "https://github.com/a/x", Version: refs[:128], Path: "CMakeLists.txt", Declaration: "GIT_TAG", UncheckedReason: reasonVariable},
		{Name: "https://github.com/a/y", Version: strings.Repeat("b", 128), Path: "CMakeLists.txt", Declaration: "GIT_TAG"},
	}
	if !reflect.DeepEqual(packages, want) {
		t.Errorf("got %+v\nwant %+v", packages, want)
	}
}

// allocations returns the bytes f allocates.
func allocations(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func commandsOf(content []byte) []Command {
	commands, err := Commands(content)
	if err != nil {
		panic(err)
	}
	return commands
}

// Like the web's CMakeDeps: past 250,000 arguments (one "a;a;…" list counts each) or 20,000 kept commands the file is
// refused before it is held in memory (4 MB of "a;" built 220 MB of arguments).
func TestAFileWithTooManyArgumentsOrCommandsIsRefused(t *testing.T) {
	for name, content := range map[string]string{
		"one list":      "set(X " + strings.Repeat("a;", MaxArguments+1) + ")\n",
		"many commands": strings.Repeat("set(A b)\n", MaxCommands+1),
		"many args":     "foo(" + strings.Repeat("a ", MaxArguments+2) + ")\n",
	} {
		if _, err := Commands([]byte(content)); !errors.Is(err, ErrTooLarge) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Commands([]byte("set(X " + strings.Repeat("a;", 1000) + ")\n" + strings.Repeat("set(A b)\n", MaxCommands-1))); err != nil {
		t.Errorf("at the caps: %v", err)
	}
}
