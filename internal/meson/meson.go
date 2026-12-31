// Package meson reads Meson subprojects pinned by subprojects/*.wrap files as packages of the GIT ecosystem: a
// [wrap-git]'s url and revision (a tag, a commit, a branch or HEAD), which the engine resolves like a CMake pin. It
// matches the web app's App\Scan\MesonWraps byte for byte (cases in testdata, copied from
// cve-monitor/web/backend/tests/Fixtures/meson).
//
// Two stages like the web app: Read parses one wrap like Meson does (Python's configparser), Packages combines the
// wraps of one Meson project (dedup, redirects, downloaded checkouts). A wrap that can't be checked stays in the
// inventory with an UncheckedReason: never sent to the engine, never clean. Whitespace, case folding and matching
// are ASCII and byte-wise, like the PHP.
package meson

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/trackmydeps/cli/internal/submodule"
)

// Wrap is one wrap file as Meson reads it: the type of its first section ("git", "file", "hg", "svn", "redirect")
// and the values packages() needs, or an empty Type when Meson refuses the file.
type Wrap struct {
	Type   string            `json:"type"`
	Values map[string]string `json:"values"`
}

// Package is one subproject. UncheckedReason is set when it can't be checked: never sent to the engine.
type Package struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	Path            string `json:"path"`
	UncheckedReason string `json:"uncheckedReason,omitempty"`
}

const (
	reasonNoRevision = "wrap-no-revision"
	reasonMalformed  = "wrap-malformed"
	reasonLocalURL   = "wrap-local-url"
	reasonFile       = "wrap-file"
	reasonWrapDB     = "wrap-wrapdb"
	reasonNotGit     = "wrap-not-git"
	reasonRedirect   = "wrap-redirect"

	space = " \t\n\r\v\f"
)

var (
	// A wrap file Meson reads: directly in a folder named "subprojects".
	wrapPath = regexp.MustCompile(`(?:^|/)subprojects/[^/]+\.wrap$`)
	// The keys Packages needs: nothing else is kept (push-url may hold credentials).
	keys    = []string{"url", "revision", "directory", "filename", "wrapdb_version", "source_url", "patch_url"}
	types   = []string{"file", "git", "hg", "svn", "redirect"}
	option  = regexp.MustCompile(`^(.*?)[ \t\v\f]*[=:][ \t\v\f]*(.*)$`)
	control = regexp.MustCompile(`[\s\x00-\x1f\x7f]`)
	commit  = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
)

// IsWrap reports whether a path (slash-separated) is a wrap file Meson reads: directly in a "subprojects" folder.
func IsWrap(p string) bool {
	return wrapPath.MatchString(p)
}

// Read parses one wrap like Meson's configparser: "=" or ":", keys lower-cased, full-line "#"/";" comments, indented
// continuation lines, [DEFAULT] values inherited; a duplicate section or key, a line without a delimiter or before
// any section, or a first section that isn't wrap-<type> is refused (empty Type).
func Read(content []byte) Wrap {
	invalid := Wrap{Values: map[string]string{}}
	text := strings.ReplaceAll(strings.ReplaceAll(string(content), "\r\n", "\n"), "\r", "\n")
	var order []string
	sections := map[string]map[string][]string{}
	section, opt := "", ""
	inSection, inOption := false, false
	indent := 0
	for _, line := range strings.Split(text, "\n") {
		value := strings.Trim(line, space)
		comment := strings.HasPrefix(value, "#") || strings.HasPrefix(value, ";")
		if value == "" || comment {
			// configparser: an empty line belongs to a multi-line value, a comment line doesn't.
			if !comment && inSection && inOption {
				sections[section][opt] = append(sections[section][opt], "")
			}
			continue
		}
		level := len(line) - len(strings.TrimLeft(line, space))
		if inSection && inOption && level > indent {
			sections[section][opt] = append(sections[section][opt], value) // a continuation line
			continue
		}
		indent = level
		if end := strings.LastIndexByte(value, ']'); strings.HasPrefix(value, "[") && end > 1 {
			section = value[1:end]
			if _, ok := sections[section]; ok && section != "DEFAULT" {
				return invalid // a duplicate section
			}
			if _, ok := sections[section]; !ok {
				sections[section] = map[string][]string{}
				order = append(order, section)
			}
			inSection, inOption = true, false
			continue
		}
		m := option.FindStringSubmatch(value)
		if !inSection || m == nil || m[1] == "" {
			return invalid // a line before any section, or no "=" / ":"
		}
		opt = asciiLower(strings.TrimRight(m[1], space))
		if _, ok := sections[section][opt]; ok {
			return invalid // a duplicate key
		}
		sections[section][opt] = []string{strings.Trim(m[2], space)}
		inOption = true
	}
	first := ""
	for _, name := range order {
		if name != "DEFAULT" {
			first = name
			break
		}
	}
	kind, ok := strings.CutPrefix(first, "wrap-")
	if !ok || !slices.Contains(types, kind) {
		return invalid
	}
	values := map[string]string{}
	for _, key := range keys {
		lines, ok := sections[first][key]
		if !ok {
			lines, ok = sections["DEFAULT"][key]
		}
		if ok {
			values[key] = strings.TrimRight(strings.Join(lines, "\n"), space)
		}
	}
	return Wrap{Type: kind, Values: values}
}

// Packages returns the inventory of one Meson project: each wrap (path relative to the project => Read of it) as a
// package, the shallowest first. Meson has one namespace of subprojects in which the main project's wrap wins: a
// name is listed once. A wrap inside another wrap's checkout folder is that dependency's own pin (downloaded, not in
// the repository): left out. A redirect stands for the wrap it names.
func Packages(files map[string]Wrap) []Package {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	slices.SortFunc(paths, func(a, b string) int {
		return cmp.Or(cmp.Compare(strings.Count(a, "/"), strings.Count(b, "/")), strings.Compare(a, b))
	})
	var checkouts []string
	for _, p := range paths {
		if files[p].Type != "redirect" {
			checkouts = append(checkouts, path.Dir(p)+"/"+directory(p, files[p])+"/")
		}
	}
	inside := func(p string) bool {
		return slices.ContainsFunc(checkouts, func(dir string) bool { return strings.HasPrefix(p, dir) })
	}
	packages := []Package{}
	seen := map[string]bool{}
	add := func(pkg Package, p string) {
		if name := name(p); !seen[name] {
			seen[name] = true
			packages = append(packages, pkg)
		}
	}
	for _, p := range paths {
		if inside(p) {
			continue
		}
		wrap := files[p]
		redirected := false
		for hops := 0; wrap.Type == "redirect" && hops < 8; hops++ {
			target, ok := redirect(p, wrap.Values["filename"])
			if !ok {
				wrap = Wrap{Values: map[string]string{}}
			} else if w, found := files[target]; found && !inside(target) {
				p, wrap = target, w
			} else {
				add(Package{Name: name(p), Path: p, UncheckedReason: reasonRedirect}, p)
				redirected = true
				break
			}
		}
		if !redirected {
			add(pkg(p, wrap), p)
		}
	}
	return packages
}

func pkg(p string, wrap Wrap) Package {
	v := wrap.Values
	n := name(p)
	unchecked := func(name, reason string) Package { return Package{Name: name, Path: p, UncheckedReason: reason} }
	// Meson refuses a "directory" that is a path; the engine a name or ref with whitespace or longer than it keeps.
	if wrap.Type == "" || strings.Contains(v["directory"], "/") {
		return unchecked(n, reasonMalformed)
	}
	url := v["url"]
	readable := url != "" && !control.MatchString(url) && utf8.RuneCountInString(url) <= 255
	// A repository URL: "scheme://" or scp-like "host:path", not a path or a file:// URL (git clone takes both).
	colon := strings.IndexByte(url, ':')
	remote := readable && colon >= 2 && !strings.Contains(url[:colon], "/") && !strings.HasPrefix(asciiLower(url), "file:")
	_, wrapdb := v["wrapdb_version"]
	wrapdb = wrapdb || isWrapDB(v["source_url"]) || isWrapDB(v["patch_url"])
	revision := v["revision"]
	switch wrap.Type {
	case "git":
		switch {
		case !readable:
			return unchecked(n, reasonMalformed)
		case !remote:
			return unchecked(n, reasonLocalURL)
		case revision == "":
			return unchecked(submodule.Name(url), reasonNoRevision)
		case control.MatchString(revision):
			return unchecked(n, reasonMalformed)
		}
		return Package{Name: submodule.Name(url), Version: normalize(revision), Path: p}
	case "file":
		if wrapdb {
			return unchecked(n, reasonWrapDB)
		}
		return unchecked(n, reasonFile)
	case "hg", "svn":
		if remote {
			return unchecked(submodule.Name(url), reasonNotGit)
		}
		return unchecked(n, reasonNotGit)
	}
	return unchecked(n, reasonMalformed) // a redirect more than 8 hops deep
}

// normalize: Meson's "head" (any case) is the remote's default branch, the engine's HEAD; a commit is lowercased.
func normalize(revision string) string {
	switch {
	case asciiLower(revision) == "head":
		return "HEAD"
	case commit.MatchString(revision):
		return strings.ToLower(revision)
	}
	return truncate(revision)
}

// redirect returns the wrap a [wrap-redirect]'s "filename" names (relative to its folder,
// "foo/subprojects/bar.wrap"), false when Meson refuses it.
func redirect(p, filename string) (string, bool) {
	parts := strings.Split(filename, "/")
	if len(parts) < 3 || len(parts)%2 != 1 || !strings.HasSuffix(filename, ".wrap") {
		return "", false
	}
	for i, part := range parts {
		if part == "" || part == ".." || part == "." || (i%2 == 1 && part != "subprojects") {
			return "", false
		}
	}
	return path.Dir(p) + "/" + filename, true
}

func directory(p string, wrap Wrap) string {
	if d := wrap.Values["directory"]; d != "" && !strings.Contains(d, "/") {
		return d
	}
	return name(p)
}

// name is the subproject's name: the wrap's file name without ".wrap".
func name(p string) string {
	return strings.TrimSuffix(path.Base(p), ".wrap")
}

func isWrapDB(url string) bool {
	url = asciiLower(url)
	return strings.HasPrefix(url, "https://wrapdb.mesonbuild.com/") || strings.HasPrefix(url, "http://wrapdb.mesonbuild.com/")
}

// truncate is PHP's mb_substr($s, 0, 128).
func truncate(s string) string {
	n := 0
	for i := range s {
		if n == 128 {
			return s[:i]
		}
		n++
	}
	return s
}

// asciiLower is PHP 8's strtolower: ASCII letters only.
func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}
