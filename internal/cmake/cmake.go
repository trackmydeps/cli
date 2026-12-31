// Package cmake reads CMake dependency declarations (FetchContent_Declare, ExternalProject_Add, CPMAddPackage,
// CPMFindPackage, CPMDeclarePackage) as packages of the GIT ecosystem: the repository URL and the ref the build
// fetches (GIT_TAG, an archive URL's tag, CPM's version), which the engine resolves to a commit. It matches the web
// app's App\Scan\CMakeDeps byte for byte (cases in testdata, copied from
// cve-monitor/web/backend/tests/Fixtures/cmake).
//
// Two stages like the web app: Commands reads one file, Packages combines the files of one CMake project. The
// patterns mirror PCRE: PHP's "$" also matches before a final newline (written "\n?$" here), and case-insensitive
// matches fold ASCII letters only (Go's (?i) also folds "ſ" and the Kelvin sign).
package cmake

import (
	"cmp"
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/trackmydeps/cli/internal/submodule"
)

// Command is a declaring or assigning command of one file: its lower-cased name, its arguments (three at most for
// set, option and unset) and whether it sits inside a block (if, foreach, while, function, macro, block).
type Command struct {
	C string   `json:"c"`
	A []string `json:"a"`
	B bool     `json:"b"`
}

// Package is one dependency declaration. UncheckedReason is set when it can't be read statically: never sent to the
// engine, never clean.
type Package struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	Path            string `json:"path"`
	Declaration     string `json:"declaration"`
	UncheckedReason string `json:"uncheckedReason,omitempty"`
}

const (
	reasonVariable   = "cmake-variable"
	reasonArchiveURL = "cmake-archive-url"
	reasonNotGit     = "cmake-not-git"
	reasonRelative   = "cmake-relative-url"

	// How many bytes ${} references may add to one value, and to all values of one Packages call; past either the
	// value is unresolved (cmake-variable), never clean. Real repository URLs, tags and versions are well under 1 KB
	// each, a project's few hundred declarations under 1 MB together.
	maxExpanded    = 65_536
	expandedBudget = 1_048_576

	// Like the web's CMakeDeps: past either, the file is too large to read (4 MB of "a;" built 220 MB of arguments).
	MaxArguments = 250_000
	MaxCommands  = 20_000
)

// ErrTooLarge: a file past MaxArguments or MaxCommands, with the web's message.
var ErrTooLarge = errors.New("A CMake file has more than 250,000 arguments or 20,000 variable and dependency commands, the most the scanner reads.") //nolint:staticcheck // the web's message

var (
	declaring = []string{"fetchcontent_declare", "externalproject_add", "cpmaddpackage", "cpmfindpackage", "cpmdeclarepackage"}
	assigning = []string{"set", "option", "unset"}
	opening   = []string{"if", "foreach", "while", "function", "macro", "block"}
	closing   = []string{"endif", "endforeach", "endwhile", "endfunction", "endmacro", "endblock"}

	reference  = regexp.MustCompile(`\$\{([A-Za-z0-9_.+\-/]+)\}`)
	unresolved = regexp.MustCompile(`\$(?:\{|<|ENV\{|CACHE\{)`)
	keyword    = regexp.MustCompile(`^[A-Z][A-Z0-9_]+\n?$`)
	commit     = regexp.MustCompile(`^[0-9a-fA-F]{40}\n?$`)
	userinfo   = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*://)[^/@]*@`)
	queryRe    = regexp.MustCompile(`[?#][^\n]*(\n?)$`)
	gitSuffix  = regexp.MustCompile(`\.git/?\n?$`)

	// Matched against the ASCII-lowercased text (foldMatch).
	cpmHost  = regexp.MustCompile(`^(gh|gl|bb):(.+)\n?$`)
	archives = []struct {
		re  *regexp.Regexp
		ref string // prefix of the ref
	}{
		{regexp.MustCompile(`^https?://github\.com/([^/]+/[^/]+)/archive/refs/tags/(.+)` + ext), ""},
		{regexp.MustCompile(`^https?://github\.com/([^/]+/[^/]+)/archive/refs/heads/(.+)` + ext), "refs/heads/"},
		{regexp.MustCompile(`^https?://github\.com/([^/]+/[^/]+)/archive/(.+)` + ext), ""},
		{regexp.MustCompile(`^https?://github\.com/([^/]+/[^/]+)/releases/download/([^/]+)/[^/]+\n?$`), ""},
		{regexp.MustCompile(codeload + `refs/tags/(.+)\n?$`), ""},
		{regexp.MustCompile(codeload + `refs/heads/(.+)\n?$`), "refs/heads/"},
		{regexp.MustCompile(codeload + `(.+)\n?$`), ""},
	}
	// GitLab: https://<host>/<group>/<project>/-/archive/<ref>/<project>-<ref>.<ext>
	gitlabArchive = regexp.MustCompile(`^(https?://[^/]+/.+?)/-/archive/([^/]+)/[^/]+` + ext)
)

const (
	ext      = `\.(?:tar\.(?:gz|bz2|xz|zst)|tgz|tbz2|txz|zip)\n?$`
	codeload = `^https?://codeload\.github\.com/([^/]+/[^/]+)/(?:legacy\.)?(?:tar\.gz|zip)/`
)

// Commands returns the declaring and assigning commands of one file, with their arguments, or ErrTooLarge.
func Commands(content []byte) ([]Command, error) {
	s := string(content)
	commands := []Command{}
	depth := 0
	left := MaxArguments
	for i := 0; i < len(s); {
		if s[i] == '#' {
			i = skipComment(s, i)
			continue
		}
		name, next, ok := invocation(s, i)
		if !ok {
			// next is the end of the identifier at i: every later offset inside it ends where it does and fails the
			// same way, so skip it whole, or a long run costs quadratic time.
			i = max(next, i+1)
			continue
		}
		var args []string
		var err error
		if args, i, err = arguments(s, next, left); err != nil {
			return nil, err
		}
		left -= len(args)
		if slices.Contains(closing, name) {
			depth = max(0, depth-1)
		}
		if slices.Contains(declaring, name) {
			commands = append(commands, Command{name, args, depth > 0})
		} else if slices.Contains(assigning, name) {
			// Three arguments tell a literal set(NAME value) from the rest: the cache stays small.
			commands = append(commands, Command{name, args[:min(3, len(args))], depth > 0})
		}
		if len(commands) > MaxCommands {
			return nil, ErrTooLarge
		}
		if slices.Contains(opening, name) {
			depth++
		}
	}
	return commands, nil
}

// Packages returns the inventory of one CMake project: each declaration's repository and ref, deduplicated (the
// first file wins). files maps a path (relative to the topmost CMakeLists.txt's folder) to its Commands; base is the
// project's repository URL, for a relative GIT_REPOSITORY.
func Packages(files map[string][]Command, base string) []Package {
	// Shallowest first, then by path: the order "first file wins" means.
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	slices.SortFunc(paths, func(a, b string) int {
		return cmp.Or(cmp.Compare(strings.Count(a, "/"), strings.Count(b, "/")), strings.Compare(a, b))
	})
	vars := variables(files)
	budget := expandedBudget
	packages := []Package{}
	seen := map[string]bool{}
	for _, path := range paths {
		for _, c := range files[path] {
			if !slices.Contains(declaring, c.C) {
				continue
			}
			p, ok := declaration(c.C, c.A, vars, base, &budget)
			if !ok {
				continue
			}
			p.Path = path
			if key := p.Name + "\x00" + p.Version + "\x00" + p.UncheckedReason; !seen[key] {
				seen[key] = true
				packages = append(packages, p)
			}
		}
	}
	return packages
}

// Archive returns the repository and ref an archive URL downloads: GitHub's /archive/ and release assets,
// codeload.github.com, and GitLab's /-/archive/ on any host.
func Archive(url string) (repo, ref string, ok bool) {
	url = userinfo.ReplaceAllString(queryRe.ReplaceAllString(url, "${1}"), "${1}")
	for _, a := range archives {
		if m := foldMatch(a.re, url); m != nil {
			return "https://github.com/" + m[1], a.ref + m[2], true
		}
	}
	if m := foldMatch(gitlabArchive, url); m != nil {
		return m[1], m[2], true
	}
	return "", "", false
}

// declaration reads one declaration as a package; false for one that fetches nothing (only a SOURCE_DIR, only
// find_package arguments). budget is what references may still add (expandedBudget).
func declaration(command string, args []string, vars map[string]string, base string, budget *int) (Package, bool) {
	cpm := strings.HasPrefix(command, "cpm")
	if command == "cpmdeclarepackage" && len(args) > 0 {
		args = args[1:] // the name CPMGetPackage() refers to
	}
	declared := ""
	if !cpm && len(args) > 0 {
		declared, args = args[0], args[1:]
	}
	if cpm && (len(args) == 1 || len(args) > 0 && args[0] == "URI") {
		arg, skip := args[0], 1
		if len(args) > 1 {
			arg = args[1]
		}
		if args[0] == "URI" {
			skip = min(2, len(args))
		}
		args = append(cpmShorthand(arg), args[skip:]...)
	}
	keys := keywords(args)
	if v := keys["NAME"]; len(v) > 0 {
		declared = v[0]
	}
	unchecked := func(name, kind, reason string) (Package, bool) {
		return Package{Name: cmp.Or(declared, name), Declaration: kind, UncheckedReason: reason}, true
	}

	for _, k := range []string{"SVN_REPOSITORY", "HG_REPOSITORY", "CVS_REPOSITORY"} {
		if _, ok := keys[k]; ok {
			return Package{Name: declared, Declaration: "URL", UncheckedReason: reasonNotGit}, true
		}
	}
	kind := "GIT_TAG"
	if cpm {
		kind = "CPM"
	}
	repository, found := first(keys, "GIT_REPOSITORY")
	for _, h := range [][2]string{{"GITHUB_REPOSITORY", "https://github.com/"}, {"GITLAB_REPOSITORY", "https://gitlab.com/"}, {"BITBUCKET_REPOSITORY", "https://bitbucket.org/"}} {
		if v, ok := first(keys, h[0]); cpm && ok {
			repository, found = h[1]+v+".git", true
		}
	}
	if found {
		tag, ok := first(keys, "GIT_TAG")
		if !ok {
			tag = "HEAD"
			if cpm {
				version, _ := first(keys, "VERSION")
				tag = "v" + version
			}
		}
		url, ok := expand(repository, vars, budget)
		if !ok {
			return unchecked(repository, kind, reasonVariable)
		}
		if url, ok = gitURL(url, base); !ok {
			return unchecked(repository, kind, reasonRelative)
		}
		return pinned(url, tag, vars, kind, budget), true
	}
	// A list of URLs is tried in order: the first is what gets built.
	raw, ok := first(keys, "URL")
	if !ok {
		return Package{}, false // SOURCE_DIR only, FIND_PACKAGE_ARGS only: nothing is downloaded
	}
	expanded, resolved := expand(raw, vars, budget)
	if !resolved {
		expanded = raw
	}
	repo, ref, ok := Archive(expanded)
	// A reference left in the repository part (undefined, or past the bounds) is no repository name.
	if !ok || unresolved.MatchString(repo) {
		reason := reasonArchiveURL
		if !resolved {
			reason = reasonVariable
		}
		return unchecked(raw, "URL", reason)
	}
	return pinned(repo, ref, vars, "URL", budget), true
}

func pinned(url, ref string, vars map[string]string, kind string, budget *int) Package {
	url = submodule.Name(url)
	expanded, ok := expand(ref, vars, budget)
	if !ok || expanded == "" {
		return Package{Name: url, Version: truncate(ref), Declaration: kind, UncheckedReason: reasonVariable}
	}
	if commit.MatchString(expanded) {
		return Package{Name: url, Version: strings.ToLower(expanded), Declaration: kind}
	}
	return Package{Name: url, Version: truncate(expanded), Declaration: kind}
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

// cpmShorthand expands CPM's single argument ("gh:fmtlib/fmt#10.2.1", "gh:nlohmann/json@3.10.5",
// "https://host/x.git@1.0#tag") to the arguments it stands for (CPM.cmake's cpm_parse_add_package_single_arg).
func cpmShorthand(arg string) []string {
	// "@version" and "#tag" in either order; a version has no "/" or ":" (git@host:org/repo.git keeps its "@").
	// PHP: /@([^@#\/:]+)(?=#|$)/, the first "@" whose run ends at "#" or the end.
	version, tag := "", ""
	for i := strings.IndexByte(arg, '@'); i >= 0; {
		end := len(arg)
		if j := strings.IndexAny(arg[i+1:], "@#/:"); j >= 0 {
			end = i + 1 + j
		}
		if end > i+1 && (end == len(arg) || arg[end] == '#') {
			version, arg = arg[i+1:end], arg[:i]+arg[end:]
			break
		}
		j := strings.IndexByte(arg[i+1:], '@')
		if j < 0 {
			break
		}
		i += 1 + j
	}
	// PHP: /#([^#@]+)$/, only the last "#" can match.
	if i := strings.LastIndexByte(arg, '#'); i >= 0 && i+1 < len(arg) && !strings.Contains(arg[i+1:], "@") {
		tag, arg = arg[i+1:], arg[:i]
	}
	git := true
	var args []string
	if m := foldMatch(cpmHost, arg); m != nil {
		args = []string{map[string]string{"gh": "GITHUB_REPOSITORY", "gl": "GITLAB_REPOSITORY", "bb": "BITBUCKET_REPOSITORY"}[strings.ToLower(m[1])], m[2]}
	} else if gitSuffix.MatchString(arg) {
		args = []string{"GIT_REPOSITORY", arg}
	} else {
		args = []string{"URL", arg} // an archive: "#" is its URL_HASH, not a tag
		git = false
	}
	if version != "" {
		args = append(args, "VERSION", version)
	}
	if tag != "" && git {
		args = append(args, "GIT_TAG", tag)
	}
	return args
}

// keywords maps each keyword to its values (up to the next keyword). A keyword is an upper-case word (GIT_TAG, URL);
// URLs and tags never are.
func keywords(args []string) map[string][]string {
	keys := map[string][]string{}
	key := ""
	for _, arg := range args {
		// "GIT_TAG HEAD": an upper-case word right after a single-value keyword is its value.
		value := key != "" && len(keys[key]) == 0 && (key == "GIT_TAG" || key == "VERSION" || key == "NAME")
		if !value && keyword.MatchString(arg) {
			key = arg
			if _, ok := keys[key]; !ok {
				keys[key] = []string{}
			}
			continue
		}
		if key != "" {
			keys[key] = append(keys[key], arg)
		}
	}
	return keys
}

func first(keys map[string][]string, key string) (string, bool) {
	if v := keys[key]; len(v) > 0 {
		return v[0], true
	}
	return "", false
}

// variables returns the variables set exactly once in the project, outside any block, to one literal value (no
// CACHE, PARENT_SCOPE or further reference): the only ones a static reading can trust.
func variables(files map[string][]Command) map[string]string {
	count := map[string]int{}
	values := map[string]string{}
	for _, commands := range files {
		for _, c := range commands {
			if !slices.Contains(assigning, c.C) || len(c.A) == 0 {
				continue
			}
			count[c.A[0]]++
			if c.C == "set" && len(c.A) == 2 && !c.B && !unresolved.MatchString(c.A[1]) {
				values[c.A[0]] = c.A[1]
			}
		}
	}
	for name := range values {
		if count[name] != 1 {
			delete(values, name)
		}
	}
	return values
}

// expand replaces ${NAME} references; false when any reference (or $ENV{}, $CACHE{}, a generator expression) can't
// be resolved, or when the references add more than maxExpanded bytes or than budget has left (what they add is
// taken from it).
func expand(value string, vars map[string]string, budget *int) (string, bool) {
	limit := min(maxExpanded, *budget)
	added := 0
	expanded := reference.ReplaceAllStringFunc(value, func(m string) string {
		v, ok := vars[m[2:len(m)-1]]
		added += len(v)
		if added > limit {
			return "" // never built: 12,000 references to a 48 KB variable would ask for 576 MB
		}
		if ok {
			return v
		}
		return m
	})
	// A failed expansion is charged too, for what it built: one Packages call does at most expandedBudget of this work.
	*budget -= min(added, limit)
	return expanded, added <= limit && !unresolved.MatchString(expanded)
}

// gitURL is App\Scan\Gitmodules::url (the twin of internal/submodule's resolveURL): a repository URL as its
// package name (submodule.Name); a relative one ("../lib.git") resolved against base like git does, false without a base.
func gitURL(url, base string) (string, bool) {
	if url == "" {
		return "", false
	}
	if !strings.HasPrefix(url, "./") && !strings.HasPrefix(url, "../") {
		return submodule.Name(url), true
	}
	base = strings.TrimRight(userinfo.ReplaceAllString(base, "${1}"), "/")
	if base == "" {
		return "", false
	}
	// Like git: "../" drops one path segment of the superproject's URL, "./" none.
	for {
		if rest, ok := strings.CutPrefix(url, "./"); ok {
			url = rest
		} else if rest, ok := strings.CutPrefix(url, "../"); ok {
			url = rest
			// PHP's (int) strrpos(): 0 when there is none.
			slash, colon := max(strings.LastIndexByte(base, '/'), 0), max(strings.LastIndexByte(base, ':'), 0)
			if colon > slash {
				base = base[:colon+1] // scp-like "git@host:org": the colon stays
			} else {
				base = base[:slash]
			}
		} else {
			break
		}
	}
	if strings.HasSuffix(base, ":") {
		return submodule.Name(base + url), true
	}
	return submodule.Name(base + "/" + url), true
}

// foldMatch matches re (written in lower case) against s case-insensitively like PCRE without /u, which folds ASCII
// letters only. The submatches are taken from s.
func foldMatch(re *regexp.Regexp, s string) []string {
	lower := []byte(s)
	for i, c := range lower {
		if 'A' <= c && c <= 'Z' {
			lower[i] = c + 'a' - 'A'
		}
	}
	idx := re.FindSubmatchIndex(lower)
	if idx == nil {
		return nil
	}
	m := make([]string, len(idx)/2)
	for i := range m {
		if idx[2*i] >= 0 {
			m[i] = s[idx[2*i]:idx[2*i+1]]
		}
	}
	return m
}

// invocation reads a command name and its "(" at i (PHP: /\G([A-Za-z_][A-Za-z0-9_]*)[ \t]*\(/): the lower-cased
// name and the offset after the "(", else the offset after the identifier at i (i when there is none).
func invocation(s string, i int) (string, int, bool) {
	j := i
	for j < len(s) && (s[j] == '_' || 'A' <= s[j] && s[j] <= 'Z' || 'a' <= s[j] && s[j] <= 'z' || j > i && '0' <= s[j] && s[j] <= '9') {
		j++
	}
	if j == i {
		return "", i, false // before the blanks: walking them from every offset of a run would be quadratic
	}
	k := j
	for k < len(s) && (s[k] == ' ' || s[k] == '\t') {
		k++
	}
	if k == len(s) || s[k] != '(' {
		return "", j, false
	}
	return strings.ToLower(s[i:j]), k + 1, true
}

// arguments reads the arguments of a command invocation from just after its "(" to its ")": quoted, bracket and
// unquoted arguments, comments skipped, nested parentheses kept balanced (they are no arguments of ours). It returns
// the offset after the closing ")".
func arguments(s string, i, left int) ([]string, int, error) {
	args := []string{}
	depth := 0
	for i < len(s) {
		if len(args) > left {
			return nil, i, ErrTooLarge
		}
		c := s[i]
		eq, bracket := bracketOpen(s, i)
		switch {
		case isSpace(c):
			i++
		case c == '#':
			i = skipComment(s, i)
		case c == '(':
			depth++
			i++
		case c == ')':
			i++
			if depth == 0 {
				return args, i, nil
			}
			depth--
		case c == '"':
			var arg string
			arg, i = quoted(s, i+1)
			args = append(args, arg)
		case bracket:
			var arg string
			arg, i = bracketBody(s, i+len(eq)+2, eq)
			if rest, ok := strings.CutPrefix(arg, "\r\n"); ok {
				arg = rest
			} else {
				arg = strings.TrimPrefix(arg, "\n")
			}
			args = append(args, arg)
		default:
			var arg string
			arg, i = unquoted(s, i)
			if strings.Count(arg, ";") > left-len(args) {
				return nil, i, ErrTooLarge // before the split: one "a;a;…" argument is as many
			}
			// An unquoted argument is a list: "a;b" is two arguments, an escaped "\;" splits nothing.
			for _, part := range strings.Split(arg, ";") {
				if part != "" {
					args = append(args, strings.ReplaceAll(part, "\x00", ";"))
				}
			}
		}
	}
	return args, i, nil
}

func quoted(s string, i int) (string, int) {
	var b strings.Builder
	for i < len(s) && s[i] != '"' {
		if s[i] == '\\' && i+1 < len(s) {
			switch next := s[i+1]; next {
			case '\n': // line continuation
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			default:
				b.WriteByte(next)
			}
			i += 2
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String(), i + 1
}

func unquoted(s string, i int) (string, int) {
	var b strings.Builder
	for i < len(s) && !isSpace(s[i]) && !strings.ContainsRune("()#\"", rune(s[i])) {
		if s[i] == '\\' && i+1 < len(s) {
			if s[i+1] == ';' {
				b.WriteByte(0) // an escaped ";" splits nothing
			} else {
				b.WriteByte(s[i+1])
			}
			i += 2
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String(), i
}

// skipComment returns the offset after a "#" line comment or a "#[[ ]]" bracket comment.
func skipComment(s string, i int) int {
	if eq, ok := bracketOpen(s, i+1); ok {
		_, end := bracketBody(s, i+1+len(eq)+2, eq)
		return end
	}
	if end := strings.IndexByte(s[i:], '\n'); end >= 0 {
		return i + end + 1
	}
	return len(s)
}

// bracketOpen reads "[", any "=" and "[" at i: the "=" run.
func bracketOpen(s string, i int) (string, bool) {
	if i >= len(s) || s[i] != '[' {
		return "", false
	}
	j := i + 1
	for j < len(s) && s[j] == '=' {
		j++
	}
	return s[i+1 : j], j < len(s) && s[j] == '['
}

// bracketBody returns the text from start to the closing "]=]" and the offset after it (to the end when unclosed).
func bracketBody(s string, start int, eq string) (string, int) {
	if end := strings.Index(s[start:], "]"+eq+"]"); end >= 0 {
		return s[start : start+end], start + end + len(eq) + 2
	}
	return s[start:], len(s)
}

// isSpace is PHP's ctype_space in the C locale.
func isSpace(c byte) bool {
	return c == ' ' || c >= '\t' && c <= '\r'
}
