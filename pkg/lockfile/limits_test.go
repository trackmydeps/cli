package lockfile

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// each joins f(item) with glue.
func each[T any](items []T, f func(T) string, glue string) string {
	parts := make([]string, len(items))
	for i, item := range items {
		parts[i] = f(item)
	}
	return strings.Join(parts, glue)
}

func upTo(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}
	return out
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// The engine's entryFloods (LockfileParserTest): one entry past 20,000 in every format, counted as it is read.
func TestTooManyPackagesAreRefusedAsTheyAreRead(t *testing.T) {
	flood := upTo(maxPackages + 1)
	lines := func(head string, line func(int) string, tail string) string {
		return head + each(flood, line, "") + tail
	}
	named := func(prefix string, entry any) map[string]any {
		m := map[string]any{}
		for _, i := range flood {
			m[fmt.Sprint(prefix, i)] = entry
		}
		return m
	}
	toml := func(i int) string { return fmt.Sprintf("[[package]]\nname = \"a%d\"\nversion = \"1\"\n", i) }
	composer := make([]map[string]string, len(flood))
	for i := range flood {
		composer[i] = map[string]string{"name": fmt.Sprintf("a/b%d", i), "version": "1"}
	}
	for _, c := range []struct{ name, file, content string }{
		{"composer.lock", "composer.lock", mustJSON(map[string]any{"packages": composer})},
		{"Pipfile.lock", "Pipfile.lock", mustJSON(map[string]any{"default": named("a", map[string]string{"version": "==1"})})},
		{"packages.lock.json", "packages.lock.json", mustJSON(map[string]any{"version": 1, "dependencies": map[string]any{"net8.0": named("A", map[string]string{"type": "Direct", "resolved": "1"})}})},
		{"Cargo.lock", "Cargo.lock", lines("version = 3\n", toml, "")},
		{"uv.lock", "uv.lock", lines("version = 1\n", toml, "")},
		{"poetry.lock", "poetry.lock", lines("", toml, "")},
		{"pnpm-lock.yaml", "pnpm-lock.yaml", lines("lockfileVersion: '9.0'\npackages:\n", func(i int) string { return fmt.Sprintf("  a%d@1: {}\n", i) }, "")},
		// Summed over pnpm's two documents, each under the limit.
		{"pnpm-lock.yaml documents", "pnpm-lock.yaml", lines("lockfileVersion: '9.0'\npackages:\n", func(i int) string {
			if i == 10_000 {
				return fmt.Sprintf("---\nlockfileVersion: '9.0'\npackages:\n  a%d@1: {}\n", i)
			}
			return fmt.Sprintf("  a%d@1: {}\n", i)
		}, "")},
		{"pnpm-lock.yaml snapshots", "pnpm-lock.yaml", lines("lockfileVersion: '9.0'\nsnapshots:\n", func(i int) string { return fmt.Sprintf("  a%d@1: {}\n", i) }, "")},
		{"yarn.lock", "yarn.lock", lines("", func(i int) string { return fmt.Sprintf("a%d@1:\n  version \"1\"\n\n", i) }, "")},
		{"yarn.lock 2+", "yarn.lock", lines("\n__metadata:\n  version: 8\n\n", func(i int) string {
			return fmt.Sprintf("\"a%d@npm:1\":\n  version: 1\n  resolution: \"a%d@npm:1\"\n", i, i)
		}, "")},
		{"Gemfile.lock", "Gemfile.lock", lines("GEM\n  remote: https://rubygems.org/\n  specs:\n", func(i int) string { return fmt.Sprintf("    a%d (1)\n", i) }, "")},
		{"go.mod", "go.mod", lines("module m\n\nrequire (\n", func(i int) string { return fmt.Sprintf("\ta/%d v1.0.0\n", i) }, ")\n")},
		// A replace names a module too.
		{"go.mod replaces", "go.mod", lines("module m\n\nreplace (\n", func(i int) string { return fmt.Sprintf("\ta/%d => b/%d v1.0.0\n", i, i) }, ")\n")},
		{"gradle.lockfile", "gradle.lockfile", lines("", func(i int) string { return fmt.Sprintf("a:b%d:1=c\n", i) }, "")},
	} {
		t.Run(c.name, func(t *testing.T) {
			want := c.file + " has more than 20,000 packages, the most the scanner checks in one file."
			if _, err := Parse(c.file, []byte(c.content), nil, nil); err == nil || err.Error() != want {
				t.Fatalf("want %q, got %v", want, err)
			}
		})
	}
	// One install path per entry: nested copies of one package are each an entry, merged into one package later.
	copies := `{"lockfileVersion":3,"packages":{` + each(upTo(maxInstallPaths+1), func(i int) string { return fmt.Sprintf(`"node_modules/a%d/node_modules/z":{}`, i) }, ",") + "}}"
	want := "package-lock.json lists more than 50,000 installed packages, the most the scanner follows in one file."
	if _, err := Parse("package-lock.json", []byte(copies), nil, nil); err == nil || err.Error() != want {
		t.Fatalf("package-lock.json: want %q, got %v", want, err)
	}
}

// The engine's parsedFanOuts (DependencyPathsTest): over 50,000 links in every format whose parser builds a graph,
// 225 packages each requiring all 225; yarn.lock counts every descriptor, Gemfile.lock every requirement line.
func TestTooManyLinksAreRefused(t *testing.T) {
	names := make([]string, 225)
	for i := range names {
		names[i] = fmt.Sprintf("p%d", i+1)
	}
	snapshots := func(prefix string, names []string) string {
		return "lockfileVersion: '9.0'\nsnapshots:\n" + each(names, func(n string) string {
			return fmt.Sprintf("  %s%s@1.0.0:\n    dependencies:\n", prefix, n) + each(names, func(d string) string { return fmt.Sprintf("      %s%s: 1.0.0", prefix, d) }, "\n")
		}, "\n")
	}
	descriptors := func(glue, prefix string) string {
		return each(upTo(50_001), func(i int) string { return fmt.Sprint(prefix, i) }, glue)
	}
	for _, c := range []struct{ name, file, content string }{
		{"pnpm-lock.yaml", "pnpm-lock.yaml", snapshots("", names)},
		// 160 x 160 in each of pnpm's two documents: 25,600 links each, 51,200 in the file.
		{"pnpm-lock.yaml documents", "pnpm-lock.yaml", snapshots("b", names[:160]) + "\n---\n" + snapshots("p", names[:160])},
		{"Cargo.lock", "Cargo.lock", each(names, func(n string) string {
			return fmt.Sprintf("[[package]]\nname = \"%s\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\ndependencies = [\n", n) + each(names, func(d string) string { return fmt.Sprintf(" \"%s\",", d) }, "\n") + "\n]"
		}, "\n\n")},
		{"uv.lock", "uv.lock", each(names, func(n string) string {
			return fmt.Sprintf("[[package]]\nname = \"%s\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\ndependencies = [", n) + each(names, func(d string) string { return fmt.Sprintf("{ name = \"%s\" }", d) }, ", ") + "]"
		}, "\n\n")},
		{"Gemfile.lock", "Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n" + each(names, func(n string) string {
			return fmt.Sprintf("    %s (1.0.0)\n", n) + each(names, func(d string) string { return "      " + d }, "\n")
		}, "\n") + "\n\nDEPENDENCIES\n  p1\n"},
		{"yarn.lock descriptors", "yarn.lock", descriptors(", ", "a@") + ":\n  version \"1\"\n"},
		{"Gemfile.lock DEPENDENCIES", "Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    a (1.0.0)\n\nDEPENDENCIES\n" + descriptors("\n", "  a") + "\n"},
		// The engine's case is one key of 50,001 descriptors; the YAML library refuses a key past 1,024 characters.
		{"yarn.lock 2+ descriptors", "yarn.lock", "\n__metadata:\n  version: 8\n\n" + each(upTo(12_501), func(i int) string {
			return fmt.Sprintf("\"a%d@npm:1, a%d@npm:2, a%d@npm:3, a%d@npm:4\":\n  version: 1\n  resolution: \"a%d@npm:1\"\n", i, i, i, i, i)
		}, "")},
	} {
		t.Run(c.name, func(t *testing.T) {
			want := c.file + " has more than 50,000 dependency links, the most the scanner follows in one file."
			if _, err := Parse(c.file, []byte(c.content), nil, nil); err == nil || err.Error() != want {
				t.Fatalf("want %q, got %v", want, err)
			}
		})
	}
	// uv.lock counts a link once per package: 160 packages naming all 160 twice are 25,600 links, not 51,200.
	twice := append(append([]string{}, names[:160]...), names[:160]...)
	uv := each(names[:160], func(n string) string {
		return fmt.Sprintf("[[package]]\nname = \"%s\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\ndependencies = [", n) + each(twice, func(d string) string { return fmt.Sprintf("{ name = \"%s\" }", d) }, ", ") + "]"
	}, "\n\n")
	if packages, err := Parse("uv.lock", []byte(uv), nil, nil); err != nil || len(packages) != 160 {
		t.Fatalf("uv.lock: %d packages, %v", len(packages), err)
	}
}

// pnpm 13 writes its project document as JSON, one flow map past the YAML flow limit: its version is named first,
// read from a key at column 0 or a JSON map's first key, never from text.
func TestPnpmVersionIsReadBeforeTheFile(t *testing.T) {
	text := strings.Repeat("a", 70_000)
	unsupported := "pnpm-lock.yaml lockfileVersion 13.0 is not supported (6 and 9 are)."
	for _, c := range []struct{ name, content, want string }{
		{"JSON on one line", "lockfileVersion: '9.0'\n---\n{\"lockfileVersion\": \"13.0\", \"x\": \"" + text + "\"}\n", unsupported},
		{"JSON", "---\nlockfileVersion: '9.0'\n\n---\n{\n\t\"lockfileVersion\": \"13.0\",\n\t\"x\": \"" + text + "\"\n}\n", unsupported},
		{"JSON after a vertical tab", "lockfileVersion: '9.0'\n---\n{\v\"lockfileVersion\": \"13.0\", \"x\": \"" + text + "\"}\n", unsupported},
		{"in a block scalar", "lockfileVersion: '9.0'\nx: |\n {\"lockfileVersion\": \"13.0\"}\n", ""},
		{"in a deprecation message", "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    deprecated: |\n      lockfileVersion: 13\n", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse("pnpm-lock.yaml", []byte(c.content), nil, nil)
			if c.want == "" && err != nil || c.want != "" && (err == nil || err.Error() != c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
		})
	}
}

// The engine's LockfileParser::incomplete(): a go.mod below go 1.17, or without a go directive, lists only the modules
// the project requires itself (the engine gives the same answer for each case, compared on 2026-12-11).
func TestIncompleteGoMod(t *testing.T) {
	const r = "require example.com/a v1.0.0\n"
	for content, want := range map[string]string{
		"module m\n" + r:                     GoModIncomplete,
		"module m\ngo 1.16\n" + r:            GoModIncomplete,
		"module m\ngo 1.17\n" + r:            "",
		"module m\n\ngo 1.21.3\n" + r:        "",
		"go 2.0\n" + r:                       "",
		"go 1\n" + r:                         GoModIncomplete,
		"go 1.21\ngo 1.16\n" + r:             GoModIncomplete, // the last go directive
		"go 1.21 // x\n" + r:                 "",
		"go v1.21\n" + r:                     GoModIncomplete,
		"go 01.017\n" + r:                    "",
		"go 99999999999999999999999.1\n" + r: "",
		"\ufeffgo 1.17\n" + r:                "",
		"module m\ngo 1.12\n":                "", // nothing required: nothing left out
		"module m\nreplace a => b v1.0.0\n":  "",
		"module m\nrequire (\n\ta v1\n)\n":   GoModIncomplete,
		"require a\n":                        "", // not a requirement
	} {
		if got := Incomplete("go.mod", []byte(content)); got != want {
			t.Errorf("%q: got %q, want %q", content, got, want)
		}
	}
	if got := Incomplete("Cargo.lock", []byte("module m\n"+r)); got != "" {
		t.Errorf("only go.mod: %q", got)
	}
}

// The engine's testAPoetryNameLockedTwiceKeepsTheDependenciesOfBoth: one numpy per Python version (markers), no groups
// or category; foo, which only the first needs, stays prod.
func TestAPoetryNameLockedTwiceKeepsTheDependenciesOfBoth(t *testing.T) {
	lock := "[[package]]\nname = \"numpy\"\nversion = \"1.24.4\"\n\n[package.dependencies]\nfoo = \"*\"\n\n" +
		"[[package]]\nname = \"numpy\"\nversion = \"1.26.4\"\n\n" +
		"[[package]]\nname = \"foo\"\nversion = \"1.0\"\n\n" +
		"[[package]]\nname = \"pytest\"\nversion = \"6.0.0\"\n\n[package.dependencies]\nfoo = \"*\"\n"
	pyproject := "[tool.poetry.dependencies]\npython = \"^3.8\"\nnumpy = \"*\"\n\n[tool.poetry.group.dev.dependencies]\npytest = \"6.0.0\"\n"
	packages, err := Parse("poetry.lock", []byte(lock), []byte(pyproject), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][2]bool{}
	for _, p := range packages {
		got[p.Name+"@"+p.Version] = [2]bool{p.IsDev != nil && *p.IsDev, p.IsDirect != nil && *p.IsDirect}
	}
	want := map[string][2]bool{"foo@1.0": {false, false}, "numpy@1.24.4": {false, true}, "numpy@1.26.4": {false, true}, "pytest@6.0.0": {true, true}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
