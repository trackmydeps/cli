// Package lockfile turns a lockfile (plus its optional manifest) into a package inventory. Pure: no I/O.
//
// It is a port of the trackmydeps engine's PHP parsers and must give the same output for the same input;
// testdata/golden holds the engine's answers.
package lockfile

import (
	"fmt"
	"path"
	"strings"
)

// Ecosystems, spelled as OSV and the trackmydeps engine spell them.
const (
	Npm       = "npm"
	Packagist = "Packagist"
	PyPI      = "PyPI"
	Go        = "Go"
	CratesIo  = "crates.io"
	RubyGems  = "RubyGems"
	NuGet     = "NuGet"
	Maven     = "Maven"
)

// lockfiles lists the supported lockfile names with their manifest ("" when none is read), in the engine's order.
// requirements files are matched by IsRequirements instead.
var lockfiles = []struct{ name, manifest string }{
	{"composer.lock", "composer.json"},
	{"package-lock.json", "package.json"},
	{"yarn.lock", "package.json"},
	{"pnpm-lock.yaml", "package.json"},
	{"poetry.lock", "pyproject.toml"},
	{"uv.lock", "pyproject.toml"},
	{"Pipfile.lock", "Pipfile"},
	{"go.mod", ""},
	{"Cargo.lock", "Cargo.toml"},
	{"Gemfile.lock", ""},
	{"packages.lock.json", ""},
	{"gradle.lockfile", ""},
}

// Files maps each supported lockfile name to its manifest ("" when none is read).
var Files = func() map[string]string {
	files := map[string]string{}
	for _, l := range lockfiles {
		files[l.name] = l.manifest
	}
	return files
}()

// Filename is the name the engine knows a lockfile by: its base name, or "requirements/<name>.txt" for a file in a
// requirements/ folder. ok is false for anything else.
func Filename(rel string) (string, bool) {
	base := path.Base(rel)
	if _, ok := Files[base]; ok {
		return base, true
	}
	if dir := path.Base(path.Dir(rel)); dir == "requirements" && IsRequirements("requirements/"+base) {
		return "requirements/" + base, true
	}
	if IsRequirements(base) {
		return base, true
	}
	return "", false
}

// EcosystemOf is the ecosystem of a lockfile name (as Filename returns it).
func EcosystemOf(filename string) string {
	switch filename {
	case "composer.lock":
		return Packagist
	case "package-lock.json", "yarn.lock", "pnpm-lock.yaml":
		return Npm
	case "poetry.lock", "uv.lock", "Pipfile.lock":
		return PyPI
	case "go.mod":
		return Go
	case "Cargo.lock":
		return CratesIo
	case "Gemfile.lock":
		return RubyGems
	case "packages.lock.json":
		return NuGet
	case "gradle.lockfile":
		return Maven
	}
	if IsRequirements(filename) {
		return PyPI
	}
	return ""
}

// Package is one installed package. IsDev and IsDirect are nil when the lockfile can't tell
// (e.g. yarn.lock without package.json).
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	IsDev     *bool  `json:"isDev"`
	IsDirect  *bool  `json:"isDirect"`
	// Informational: findings are low and never alerted (Go stdlib from the go directive, only a minimum).
	Informational bool `json:"informational,omitempty"`
}

// Limits of what one lockfile may list, the engine's: past them it refuses the file, so the CLI does too, while it
// reads, before the entries' memory is spent.
const (
	// maxPackages: entries a lockfile lists (Scanner::MAX_PACKAGES), counted as listed: one in two NuGet target
	// frameworks or both Pipfile sections counts twice.
	maxPackages = 20_000
	// maxLinks: dependency links a parser that builds a graph follows (DependencyPaths::MAX_LINKS).
	maxLinks = 50_000
	// maxInstallPaths: package-lock.json entries, one per install path (PackageLockParser::MAX_INSTALL_PATHS).
	maxInstallPaths = 50_000
)

func assertEntries(entries int, file string) error {
	if entries > maxPackages {
		return invalid("%s has more than %s packages, the most the scanner checks in one file.", file, thousands(maxPackages))
	}
	return nil
}

// link counts more links of the graph being built in *links.
func link(links *int, file string, more int) error {
	if *links += more; *links > maxLinks {
		return invalid("%s has more than %s dependency links, the most the scanner follows in one file.", file, thousands(maxLinks))
	}
	return nil
}

// InvalidError is a lockfile or manifest that can't be read.
type InvalidError struct{ msg string }

func (e *InvalidError) Error() string { return e.msg }

func invalid(format string, args ...any) error {
	return &InvalidError{fmt.Sprintf(format, args...)}
}

// Parse returns one package per (ecosystem, name, version); flags merged: prod wins over dev, direct over transitive.
// filename is the name Filename gives; manifest may be nil; includes (requirements files only) maps the paths of
// "-r" files, relative to the lockfile's folder, to their content.
func Parse(filename string, content, manifest []byte, includes map[string][]byte) ([]Package, error) {
	if _, ok := Files[filename]; !ok && !IsRequirements(filename) {
		names := make([]string, 0, len(lockfiles))
		for _, l := range lockfiles {
			names = append(names, l.name)
		}
		return nil, invalid(`Unsupported lockfile "%s"; expected one of: %s, or requirements*.txt.`, filename, strings.Join(names, ", "))
	}
	content = withoutBOM(content)
	if len(includes) > 0 {
		stripped := make(map[string][]byte, len(includes))
		for path, include := range includes {
			stripped[path] = withoutBOM(include)
		}
		includes = stripped
	}
	var manifestData any
	if name := Files[filename]; manifest != nil && name != "" {
		manifest = withoutBOM(manifest)
		var err error
		if strings.HasSuffix(name, ".json") {
			manifestData, err = decodeJSON(manifest, name)
		} else {
			manifestData, err = decodeTOML(manifest, name)
		}
		if err != nil {
			return nil, err
		}
	}

	var packages []Package
	var err error
	switch filename {
	case "composer.lock":
		packages, err = parseComposer(content, manifestData)
	case "package-lock.json":
		packages, err = parsePackageLock(content)
	case "yarn.lock":
		packages, err = parseYarn(content, manifestData)
	case "pnpm-lock.yaml":
		packages, err = parsePnpm(content)
	case "poetry.lock":
		packages, err = parsePoetry(content, manifestData)
	case "uv.lock":
		packages, err = parseUv(content)
	case "Pipfile.lock":
		packages, err = parsePipfileLock(content, manifestData)
	case "go.mod":
		packages, err = parseGoMod(content)
	case "Cargo.lock":
		packages, err = parseCargo(content, manifestData)
	case "Gemfile.lock":
		packages, err = parseGemfileLock(content)
	case "packages.lock.json":
		packages, err = parseNuGetLock(content)
	case "gradle.lockfile":
		packages, err = parseGradleLockfile(content)
	default:
		packages = parseRequirements(filename, content, includes)
	}
	if err != nil {
		return nil, err
	}
	return Merge(packages), nil
}

// Merge keeps one package per (ecosystem, name, version) in first-occurrence order: dev only if every occurrence is dev,
// direct if any occurrence is direct.
func Merge(packages []Package) []Package {
	merged := make([]Package, 0, len(packages))
	index := map[string]int{}
	for _, p := range packages {
		key := p.Ecosystem + "\x00" + p.Name + "\x00" + p.Version
		i, seen := index[key]
		if !seen {
			index[key] = len(merged)
			merged = append(merged, p)
			continue
		}
		prev := merged[i]
		merged[i] = Package{p.Ecosystem, p.Name, p.Version, and(prev.IsDev, p.IsDev), or(prev.IsDirect, p.IsDirect), prev.Informational && p.Informational}
	}
	return merged
}

func and(a, b *bool) *bool {
	switch {
	case isFalse(a) || isFalse(b):
		return boolPtr(false)
	case a == nil || b == nil:
		return nil
	}
	return boolPtr(true)
}

func or(a, b *bool) *bool {
	switch {
	case isTrue(a) || isTrue(b):
		return boolPtr(true)
	case a == nil || b == nil:
		return nil
	}
	return boolPtr(false)
}

func isTrue(b *bool) bool  { return b != nil && *b }
func isFalse(b *bool) bool { return b != nil && !*b }
func boolPtr(b bool) *bool { return &b }

// split splits "name@range" (name may be scoped: "@babel/core@^7.0.0") into name and range.
func split(descriptor string) (string, string) {
	if len(descriptor) > 1 {
		if at := strings.IndexByte(descriptor[1:], '@'); at >= 0 {
			return descriptor[:at+1], descriptor[at+2:]
		}
	}
	return descriptor, ""
}

// hasAtAfterFirst is PHP's strpos($s, '@', 1) !== false.
func hasAtAfterFirst(s string) bool {
	return len(s) > 1 && strings.IndexByte(s[1:], '@') >= 0
}
