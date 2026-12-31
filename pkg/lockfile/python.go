package lockfile

import (
	"path"
	"regexp"
	"strings"
)

// RequirementsMaxIncludes caps the files a requirements file pulls in with "-r".
const RequirementsMaxIncludes = 20

var (
	requirementsName  = regexp.MustCompile(`^(?:requirements[^/]*\.txt|requirements/[^/]+\.txt)$`)
	pep503Separators  = regexp.MustCompile(`[-_.]+`)
	pep508Name        = regexp.MustCompile(`^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)`)
	reqInclude        = regexp.MustCompile(`^(?:-r|--requirement)(?:\s*=\s*|\s*)(\S+)`)
	reqEditable       = regexp.MustCompile(`^(?:-e|--editable)\s*=?\s*(\S+)`)
	reqDirectRef      = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*@`)
	reqURL            = regexp.MustCompile(`^(?:git|hg|svn|bzr)\+|^[./~]`)
	reqRequirement    = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*([^;]*)`)
	reqOptions        = regexp.MustCompile(`\s+--?[A-Za-z].*$`)
	reqPin            = regexp.MustCompile(`^===?\s*([^\s,*;]+)$`)
	reqEgg            = regexp.MustCompile(`[#&]egg=([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)`)
	reqDevName        = regexp.MustCompile(`(?i)dev|test|lint`)
	reqCommentLine    = regexp.MustCompile(`^[ \t\n\v\f\r]*#`) // PCRE's \s: Go's lacks \v
	reqLineBreak      = regexp.MustCompile(`\r?\n`)
	reqComment        = regexp.MustCompile(`(^|\s)#.*$`)
	pipfileVersionEqs = regexp.MustCompile(`^===?`)
)

// IsRequirements reports whether name (relative path) is a requirements file the engine reads:
// requirements*.txt, or any .txt directly in a requirements/ folder.
func IsRequirements(name string) bool { return requirementsName.MatchString(name) }

// RequirementsIncludes lists the "-r" references of a requirements file, as written.
func RequirementsIncludes(content []byte) []string {
	var refs []string
	for _, line := range requirementLines(string(withoutBOM(content))) {
		if m := reqInclude.FindStringSubmatch(line); m != nil {
			refs = append(refs, m[1])
		}
	}
	return refs
}

func pythonNormalize(name string) string {
	return pep503Separators.ReplaceAllString(asciiLower(name), "-")
}

func requirementsDevName(p string) bool { return reqDevName.MatchString(path.Base(p)) }

// NormalizePath resolves "." and ".." in a forward-slash path; ".." above the start stays.
func NormalizePath(p string) string {
	var parts []string
	for _, part := range strings.Split(strings.ReplaceAll(p, `\`, "/"), "/") {
		switch {
		case part == "" || part == ".":
		case part == ".." && len(parts) > 0 && parts[len(parts)-1] != "..":
			parts = parts[:len(parts)-1]
		default:
			parts = append(parts, part)
		}
	}
	return strings.Join(parts, "/")
}

func parseRequirements(filename string, content []byte, includes map[string][]byte) []Package {
	var packages []Package
	visited := map[string]bool{}
	requirementsFile("", string(content), requirementsDevName(filename), includes, visited, &packages)
	return packages
}

func requirementsFile(dir, content string, dev bool, includes map[string][]byte, visited map[string]bool, packages *[]Package) {
	for _, line := range requirementLines(content) {
		if m := reqInclude.FindStringSubmatch(line); m != nil {
			p := NormalizePath(dir + m[1])
			if included, ok := includes[p]; ok && !visited[p] && len(visited) < RequirementsMaxIncludes {
				visited[p] = true
				sub := ""
				if slash := strings.LastIndexByte(p, '/'); slash >= 0 {
					sub = p[:slash+1]
				}
				requirementsFile(sub, string(included), dev || requirementsDevName(p), includes, visited, packages)
			}
			continue
		}
		name, version := "", ""
		if m := reqEditable.FindStringSubmatch(line); m != nil {
			name = egg(m[1])
		} else if strings.HasPrefix(line, "-") {
			continue
		} else if m := reqDirectRef.FindStringSubmatch(line); m != nil {
			name = m[1]
		} else if strings.Contains(line, "://") || reqURL.MatchString(line) {
			name = egg(line)
		} else if m := reqRequirement.FindStringSubmatch(line); m != nil {
			name = m[1]
			spec := phpTrim(reqOptions.ReplaceAllString(m[2], ""))
			if pin := reqPin.FindStringSubmatch(spec); pin != nil {
				version = pin[1]
			}
		}
		if name != "" {
			*packages = append(*packages, Package{PyPI, name, version, boolPtr(dev), boolPtr(true), false})
		}
	}
}

// requirementLines: continuations joined, comments and blank lines dropped. Like pip, a backslash at the end of a
// comment-only line does not continue it ("# cache in C:\pip\" keeps the next requirement).
func requirementLines(content string) []string {
	var out []string
	joined := ""
	for _, line := range reqLineBreak.Split(content+"\n", -1) { // "\n": a continuation on the last line still ends
		if strings.HasSuffix(line, "\\") && !reqCommentLine.MatchString(line) {
			joined += line[:len(line)-1] + " "
			continue
		}
		line = phpTrim(reqComment.ReplaceAllString(joined+line, ""))
		joined = ""
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func egg(url string) string {
	if m := reqEgg.FindStringSubmatch(url); m != nil {
		return m[1]
	}
	return ""
}

// pythonDeclared: the dependencies a pyproject.toml declares, normalized name => dev (prod wins).
func pythonDeclared(pyproject any) map[string]bool {
	declared := map[string]bool{}
	add := func(name string, dev bool) {
		key := pythonNormalize(name)
		if previous, seen := declared[key]; key != "python" && (!seen || previous) {
			declared[key] = dev
		}
	}
	pep508 := func(requirements any, dev bool) {
		for _, e := range entries(requirements) {
			if m := pep508Name.FindStringSubmatch(strOr(e.value, "")); m != nil {
				add(m[1], dev)
			}
		}
	}
	poetry := func(table any, dev bool) {
		for _, e := range entries(table) {
			add(e.key, dev)
		}
	}
	project := get(pyproject, "project")
	pep508(get(project, "dependencies"), false)
	for _, e := range entries(get(project, "optional-dependencies")) {
		pep508(e.value, false)
	}
	for _, e := range entries(get(pyproject, "dependency-groups")) {
		pep508(e.value, true)
	}
	tool := get(get(pyproject, "tool"), "poetry")
	poetry(get(tool, "dependencies"), false)
	poetry(get(tool, "dev-dependencies"), true)
	for _, e := range entries(get(tool, "group")) {
		poetry(get(e.value, "dependencies"), true)
	}
	return declared
}

type poetryEntry struct {
	name, key, version string
	groups             []string // nil without "groups"
	category           *string
	dependencies       []string
	skip               bool
}

func parsePoetry(content []byte, pyproject any) ([]Package, error) {
	lock, err := decodeTOML(content, "poetry.lock")
	if err != nil {
		return nil, err
	}
	if err := assertEntries(len(entries(get(lock, "package"))), "poetry.lock"); err != nil {
		return nil, err
	}
	var list []poetryEntry
	for _, e := range entries(get(lock, "package")) {
		name, ok1 := str(get(e.value, "name"))
		version, ok2 := str(get(e.value, "version"))
		if !ok1 || !ok2 {
			return nil, invalid("poetry.lock package without name or version.")
		}
		entry := poetryEntry{name: name, key: pythonNormalize(name), version: version}
		for _, d := range entries(get(e.value, "dependencies")) {
			entry.dependencies = append(entry.dependencies, pythonNormalize(d.key))
		}
		if groups := get(e.value, "groups"); groups != nil {
			entry.groups = []string{}
			for _, g := range entries(groups) {
				if s, ok := str(g.value); ok {
					entry.groups = append(entry.groups, s)
				}
			}
		}
		if c, ok := str(get(e.value, "category")); ok {
			entry.category = &c
		}
		sourceType, _ := str(get(get(e.value, "source"), "type"))
		entry.skip = sourceType == "git" || sourceType == "directory" || sourceType == "file" || sourceType == "url"
		list = append(list, entry)
	}

	var declared map[string]bool
	var graphDev func(string) *bool
	if pyproject != nil {
		declared = pythonDeclared(pyproject)
		bare := false
		for _, entry := range list {
			bare = bare || (entry.groups == nil && entry.category == nil)
		}
		if bare {
			edges := map[string][]string{}
			// A name locked once per Python marker (one numpy for 3.8, another for 3.9) needs what every copy needs.
			for _, entry := range list {
				edges[entry.key] = append(edges[entry.key], entry.dependencies...)
			}
			var prod, dev []string
			for key, isDev := range declared {
				if isDev {
					dev = append(dev, key)
				} else {
					prod = append(prod, key)
				}
			}
			graphDev = devClassifier(edges, prod, dev)
		}
	}

	var packages []Package
	for _, entry := range list {
		if entry.skip {
			continue
		}
		var isDev *bool
		switch {
		case entry.groups != nil:
			isDev = boolPtr(!contains(entry.groups, "main"))
		case entry.category != nil:
			isDev = boolPtr(*entry.category == "dev")
		case graphDev != nil:
			isDev = graphDev(entry.key)
		}
		var isDirect *bool
		if declared != nil {
			_, direct := declared[entry.key]
			isDirect = boolPtr(direct)
		}
		packages = append(packages, Package{PyPI, entry.name, entry.version, isDev, isDirect, false})
	}
	return packages, nil
}

func parseUv(content []byte) ([]Package, error) {
	lock, err := decodeTOML(content, "uv.lock")
	if err != nil {
		return nil, err
	}
	if err := assertEntries(len(entries(get(lock, "package"))), "uv.lock"); err != nil {
		return nil, err
	}
	var ids []string
	byID := map[string]any{}
	byName := map[string][]string{}
	versions := map[[2]string]bool{}
	for _, e := range entries(get(lock, "package")) {
		name, ok := str(get(e.value, "name"))
		if !ok {
			return nil, invalid("uv.lock package without a name.")
		}
		version := strOr(get(e.value, "version"), "")
		id := name + " " + version
		if _, seen := byID[id]; !seen {
			ids = append(ids, id)
		}
		byID[id] = e.value
		byName[name] = append(byName[name], id)
		versions[[2]string{name, version}] = true
	}
	// A reference names the version only when the name is locked more than once; one that doesn't anyway links every
	// version, within fanOut's budget. Looked up by key: searching the name's versions per reference was quadratic
	// (thousands of versions of one name).
	budget := maxExtraLinks
	resolve := func(reference any) []string {
		name := strOr(get(reference, "name"), "")
		version, ok := str(get(reference, "version"))
		if !ok {
			return fanOut(byName[name], &budget)
		}
		if versions[[2]string{name, version}] {
			return []string{name + " " + version}
		}
		return nil
	}
	// Each id once per call, counted as a link as it resolves.
	links := 0
	references := func(entry any, tables ...string) ([]string, error) {
		var out []string
		seen := map[string]bool{}
		for _, table := range tables {
			lists := []any{get(entry, table)}
			if table != "dependencies" {
				lists = nil
				for _, e := range entries(get(entry, table)) {
					lists = append(lists, e.value)
				}
			}
			for _, list := range lists {
				for _, r := range entries(list) {
					for _, id := range resolve(r.value) {
						if !seen[id] {
							if err := link(&links, "uv.lock", 1); err != nil {
								return nil, err
							}
							seen[id] = true
							out = append(out, id)
						}
					}
				}
			}
		}
		return out, nil
	}

	edges := map[string][]string{}
	var prod, dev []string
	for _, id := range ids {
		entry := byID[id]
		source := get(entry, "source")
		if get(source, "virtual") != nil || get(source, "editable") != nil {
			refs, err := references(entry, "dependencies", "optional-dependencies")
			if err != nil {
				return nil, err
			}
			prod = append(prod, refs...)
			if refs, err = references(entry, "dev-dependencies"); err != nil {
				return nil, err
			}
			dev = append(dev, refs...)
			continue
		}
		refs, err := references(entry, "dependencies", "optional-dependencies")
		if err != nil {
			return nil, err
		}
		edges[id] = append(edges[id], refs...)
	}
	classify := devClassifier(edges, prod, dev)
	// Past the budget of links some prod paths may be missing: what reads dev-only is unknown instead, never lowered.
	isDev := func(id string) *bool {
		if d := classify(id); budget >= 0 || !isTrue(d) {
			return d
		}
		return nil
	}
	direct := map[string]bool{}
	for _, id := range append(append([]string{}, prod...), dev...) {
		direct[id] = true
	}

	var packages []Package
	for _, id := range ids {
		entry := byID[id]
		if get(get(entry, "source"), "registry") == nil {
			continue
		}
		packages = append(packages, Package{PyPI, strOr(get(entry, "name"), ""), strOr(get(entry, "version"), ""), isDev(id), boolPtr(direct[id]), false})
	}
	return packages, nil
}

// maxExtraLinks: the links a lockfile's references that name no version may add beyond one per reference (the
// engine's DependencyGraph::MAX_EXTRA_LINKS). m versions of a name required by n packages are m x n links.
const maxExtraLinks = 10_000

// fanOut: the ids a reference that names no version links to, charged to the lockfile's budget of extra links (below
// 0 once a reference got only its first). The engine's DependencyGraph::fanOut().
func fanOut(ids []string, budget *int) []string {
	if len(ids)-1 <= *budget {
		*budget -= max(0, len(ids)-1)
		return ids
	}
	*budget = -1
	return ids[:1]
}

func parsePipfileLock(content []byte, pipfile any) ([]Package, error) {
	lock, err := decodeJSON(content, "Pipfile.lock")
	if err != nil {
		return nil, err
	}
	var direct map[string]bool
	if pipfile != nil {
		direct = map[string]bool{}
		for _, section := range []string{"packages", "dev-packages"} {
			for _, e := range entries(get(pipfile, section)) {
				direct[pythonNormalize(e.key)] = true
			}
		}
	}
	if err := assertEntries(len(entries(get(lock, "default")))+len(entries(get(lock, "develop"))), "Pipfile.lock"); err != nil {
		return nil, err
	}
	var packages []Package
	for _, section := range []struct {
		name string
		dev  bool
	}{{"default", false}, {"develop", true}} {
		for _, e := range entries(get(lock, section.name)) {
			version, ok := str(get(e.value, "version"))
			if !ok {
				continue
			}
			var isDirect *bool
			if direct != nil {
				isDirect = boolPtr(direct[pythonNormalize(e.key)])
			}
			packages = append(packages, Package{PyPI, e.key, pipfileVersionEqs.ReplaceAllString(version, ""), boolPtr(section.dev), isDirect, false})
		}
	}
	return packages, nil
}

// phpTrim is PHP's trim(): spaces, tabs, newlines, NUL and vertical tabs.
func phpTrim(s string) string { return strings.Trim(s, " \t\n\r\x00\x0B") }

// asciiLower is PHP 8's strtolower: ASCII letters only.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}
