package lockfile

import (
	"bytes"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// Both yarns refuse an empty key: classic's lockfile parser ("Expected a key"), berry's parseDescriptor().
var errYarnEmptyDescriptor = invalid("yarn.lock: an empty package descriptor.")

type yarnEntry struct {
	descriptors  []string
	name         string
	version      string
	dependencies []string
	resolved     string
}

// yarn.lock, classic (v1, own text format) and berry (v2+, YAML with "__metadata"). npm 7 and 8 also rewrite classic
// files when a project has one: they quote the keys ("version" "2.2.0") and leave empty entries ("ajv@^8.0.0":)
// for descriptors another entry serves, and sometimes drop "version" while "resolved" names the registry tarball.
// Neither marks dev or direct packages: with package.json, direct = its dependencies, and dev = reachable
// only from devDependencies. Without package.json both stay nil.
func parseYarn(content []byte, manifest any) ([]Package, error) {
	berry := bytes.Contains(content, []byte("\n__metadata:"))
	var list []yarnEntry
	var err error
	if berry {
		list, err = berryEntries(content)
	} else {
		list, err = classicEntries(content)
	}
	if err != nil {
		return nil, err
	}

	ids := make([]string, len(list))
	byDescriptor := map[string]string{}
	byAlias := map[string][]string{}
	for i, e := range list {
		ids[i] = "e" + strconv.Itoa(i)
		for _, d := range e.descriptors {
			if d == "" {
				return nil, errYarnEmptyDescriptor
			}
			byDescriptor[d] = ids[i]
			name, _ := split(d)
			// ids are added in entry order: comparing the last one, not searching them all (quadratic for one name).
			if list := byAlias[name]; len(list) == 0 || list[len(list)-1] != ids[i] {
				byAlias[name] = append(byAlias[name], ids[i])
			}
		}
	}
	// A descriptor not spelled exactly like a key still resolves if only one entry has that package name.
	resolve := func(descriptor string) (string, bool) {
		if id, ok := byDescriptor[descriptor]; ok {
			return id, true
		}
		name, _ := split(descriptor)
		if candidates := byAlias[name]; len(candidates) == 1 {
			return candidates[0], true
		}
		return "", false
	}

	edges := map[string][]string{}
	for i, e := range list {
		for _, d := range e.dependencies {
			if id, ok := resolve(d); ok {
				edges[ids[i]] = append(edges[ids[i]], id)
			}
		}
	}

	isDev := func(string) *bool { return nil }
	var direct map[string]bool
	if manifest != nil {
		roots := func(deps map[string]string) []string {
			var out []string
			for name, spec := range deps {
				// berry spells registry ranges with the protocol: "lodash@npm:4.17.4"
				if berry && !strings.Contains(spec, ":") {
					spec = "npm:" + spec
				}
				if id, ok := resolve(name + "@" + spec); ok {
					out = append(out, id)
				}
			}
			return out
		}
		prodRoots := roots(dependencies(manifest, "dependencies", "optionalDependencies", "peerDependencies"))
		devRoots := roots(dependencies(manifest, "devDependencies"))
		isDev = devClassifier(edges, prodRoots, devRoots)
		direct = map[string]bool{}
		for _, id := range append(prodRoots, devRoots...) {
			direct[id] = true
		}
	}

	packages := make([]Package, 0, len(list))
	for i, e := range list {
		var isDirect *bool
		if direct != nil {
			isDirect = boolPtr(direct[ids[i]])
		}
		packages = append(packages, Package{Npm, e.name, e.version, isDev(ids[i]), isDirect, false})
	}
	return packages, nil
}

var (
	yarnField    = regexp.MustCompile(`^  "?(\w+)"?:?\s*(.*)$`)
	yarnQuoted   = regexp.MustCompile(`^    "(.+?)" "?([^"]*)"?$`)
	yarnUnquoted = regexp.MustCompile(`^    (.+?) "?([^"]*)"?$`)
	yarnLocal    = regexp.MustCompile(`^(?:workspace|portal|link|file|exec):`)
)

func classicEntries(content []byte) ([]yarnEntry, error) {
	var list []yarnEntry
	var current *yarnEntry
	fields := 0
	// Each descriptor is a range some package asks for: counted as a link.
	links := 0
	inDependencies := false
	for _, line := range lines(content) {
		if strings.Trim(line, " \t\n\r\x00\x0b") == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") {
			// New entry: "name@range, name@other-range:"
			if current != nil && fields > 0 {
				if list = append(list, *current); len(list) > maxPackages {
					return nil, assertEntries(len(list), "yarn.lock")
				}
			}
			fields = 0
			var descriptors []string
			for _, d := range strings.Split(strings.TrimRight(line, ":"), ", ") {
				descriptors = append(descriptors, strings.Trim(d, ` "`))
			}
			if err := link(&links, "yarn.lock", len(descriptors)); err != nil {
				return nil, err
			}
			if descriptors[0] == "" {
				return nil, errYarnEmptyDescriptor
			}
			alias, version := split(descriptors[0])
			name := alias
			// Alias "old-lodash@npm:lodash@4.17.15": the installed package is lodash.
			if strings.HasPrefix(version, "npm:") && len(version) > 5 && strings.Contains(version[5:], "@") {
				name, _ = split(version[4:])
			}
			current = &yarnEntry{descriptors: descriptors, name: name}
			inDependencies = false
			continue
		}
		if current == nil {
			return nil, invalid("yarn.lock: indented line before the first entry.")
		}
		if m := yarnField.FindStringSubmatch(line); m != nil {
			fields++
			inDependencies = m[1] == "dependencies" || m[1] == "optionalDependencies"
			switch m[1] {
			case "version":
				current.version = strings.Trim(m[2], `"`)
			case "resolved":
				current.resolved = strings.Trim(m[2], `"`)
			}
		} else if inDependencies {
			m := yarnQuoted.FindStringSubmatch(line)
			if m == nil {
				m = yarnUnquoted.FindStringSubmatch(line)
			}
			if m != nil {
				current.dependencies = append(current.dependencies, m[1]+"@"+m[2])
			}
		}
	}
	if current != nil && fields > 0 {
		if list = append(list, *current); len(list) > maxPackages {
			return nil, assertEntries(len(list), "yarn.lock")
		}
	}

	for i, e := range list {
		// ".../@types/node/-/node-17.0.4.tgz": the version is in the registry tarball's file name
		tarball := regexp.MustCompile(`/-/` + regexp.QuoteMeta(path.Base(e.name)) + `-([^/]+?)\.tgz(?:#.*)?$`)
		if m := tarball.FindStringSubmatch(e.resolved); e.version == "" && m != nil {
			list[i].version = m[1]
		}
		if list[i].version == "" {
			return nil, invalid(`yarn.lock entry "%s" has no version.`, e.descriptors[0])
		}
	}
	return list, nil
}

func berryEntries(content []byte) ([]yarnEntry, error) {
	lock, err := decodeYAML(content, "yarn.lock")
	if err != nil {
		return nil, err
	}
	if err := assertEntries(len(entries(lock)), "yarn.lock"); err != nil {
		return nil, err
	}
	var list []yarnEntry
	links := 0
	for _, e := range entries(lock) {
		resolution, okResolution := str(get(e.value, "resolution"))
		version, okVersion := str(get(e.value, "version"))
		if e.key == "__metadata" || !okResolution || !okVersion {
			continue
		}
		if resolution == "" {
			return nil, errYarnEmptyDescriptor
		}
		// The project's own code (workspaces, portal:/link:/file:/exec: folders) is not the registry package of that name.
		if _, protocol := split(resolution); yarnLocal.MatchString(protocol) {
			continue
		}
		var deps []string
		for _, section := range []string{"dependencies", "optionalDependencies"} {
			for _, d := range entries(get(e.value, section)) {
				deps = append(deps, d.key+"@"+strOr(d.value, ""))
			}
		}
		var descriptors []string
		for _, d := range strings.Split(e.key, ",") {
			descriptors = append(descriptors, strings.Trim(d, " \t\n\r\x00\x0b"))
		}
		if err := link(&links, "yarn.lock", len(descriptors)); err != nil {
			return nil, err
		}
		name, _ := split(resolution) // "lodash@npm:4.17.15" also for aliases
		list = append(list, yarnEntry{descriptors: descriptors, name: name, version: version, dependencies: deps})
	}
	return list, nil
}

func contains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

// devClassifier: prod if reachable from a prod root, dev if only from dev roots, nil if from neither.
func devClassifier(edges map[string][]string, prodRoots, devRoots []string) func(string) *bool {
	prod := reachable(edges, prodRoots)
	dev := reachable(edges, devRoots)
	return func(node string) *bool {
		switch {
		case prod[node]:
			return boolPtr(false)
		case dev[node]:
			return boolPtr(true)
		}
		return nil
	}
}

func reachable(edges map[string][]string, roots []string) map[string]bool {
	seen := map[string]bool{}
	stack := append([]string(nil), roots...)
	for len(stack) > 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[node] {
			continue
		}
		seen[node] = true
		stack = append(stack, edges[node]...)
	}
	return seen
}

// lines splits like PCRE's \R without the u flag: \r\n, \n, \v, \f, \r and the byte 0x85.
func lines(content []byte) []string {
	var out []string
	start := 0
	for i := 0; i < len(content); i++ {
		switch content[i] {
		case '\r':
			out = append(out, string(content[start:i]))
			if i+1 < len(content) && content[i+1] == '\n' {
				i++
			}
			start = i + 1
		case '\n', '\v', '\f', 0x85:
			out = append(out, string(content[start:i]))
			start = i + 1
		}
	}
	return append(out, string(content[start:]))
}
