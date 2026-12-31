// Package conan reads Conan requirements as packages of the Native ecosystem (C/C++ libraries matched through NVD's
// CPE data): a conan.lock's exact references (transitive ones too), else a conanfile.py's or conanfile.txt's. It
// matches the web app's App\Scan\ConanDeps byte for byte (cases in testdata, copied from
// cve-monitor/web/backend/tests/Fixtures/conan).
//
// conanfile.py is never run: its requires attributes and self.requires() calls (tool_, build_, test_ too) are read
// when they are plain strings. Anything else (an f-string, a variable) is listed with an UncheckedReason, like a
// version range: never sent to the engine, never clean. Whitespace, case folding and matching are ASCII and
// byte-wise, like the PHP.
package conan

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Package is one requirement. IsDirect is nil for a lock's references (the lock doesn't say which are direct).
type Package struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	IsDev           bool   `json:"isDev"`
	IsDirect        *bool  `json:"isDirect"`
	UncheckedReason string `json:"uncheckedReason,omitempty"`
}

const (
	reasonRange     = "conan-range"
	reasonDynamic   = "conan-dynamic"
	reasonMalformed = "conan-malformed"

	// PHP's trim() characters, and PCRE's \s (which has \v, Go's \s hasn't).
	phpTrim = " \t\n\r\x00\x0B"
	space   = `\t\n\x0B\f\r `
)

// Files are the file names, the first one present in a folder is its target (Conan prefers conanfile.py to
// conanfile.txt).
var Files = []string{"conan.lock", "conanfile.py", "conanfile.txt"}

// kinds: conanfile.txt sections and conanfile.py attributes or methods => whether they are build-time (dev).
var kinds = map[string]bool{"requires": false, "tool_requires": true, "build_requires": true, "test_requires": true}

var (
	// A reference: name/version[@user[/channel]], the version maybe a [range] (revision and the rest cut off). Conan 1
	// allowed upper case in names (Boost/1.60.0@lasote/stable): read as Conan 2 names them, lower case.
	ref     = regexp.MustCompile(`^([A-Za-z0-9_][A-Za-z0-9_+.-]*)/(\[[^\]]*\]|[^@#%:/` + space + `\[\]]+)(?:@[^` + space + `]*)?$`)
	literal = regexp.MustCompile(`^[rR]?("[^"\\\n]*"|'[^'\\\n]*')$`)
	section = regexp.MustCompile(`^\[([^\]]+)\]$`)
	call    = regexp.MustCompile(`(?m)\bself\.(requires|tool_requires|build_requires|test_requires)[` + space + `]*\(|^[ \t]*(requires|tool_requires|build_requires|test_requires)[ \t]*=`)
	dynamic = regexp.MustCompile(`^[fF]?[rR]?[fF]?["']([A-Za-z0-9_][A-Za-z0-9_+.-]*)/`)
	spaces  = regexp.MustCompile(`[` + space + `]+`)
	rest    = regexp.MustCompile(`^[` + space + `,()\[\]]*$`)
)

// IsFile reports whether name is a Conan file.
func IsFile(name string) bool {
	for _, f := range Files {
		if f == name {
			return true
		}
	}
	return false
}

// Packages reads one Conan file (filename is its base name).
func Packages(filename string, content []byte) []Package {
	switch filename {
	case "conan.lock":
		return lock(content)
	case "conanfile.py":
		return python(string(content))
	}
	return text(string(content))
}

// Ref is a reference's name and version (name lower-cased, version as written), ok false for a string that isn't one.
func Ref(s string) (name, version string, ok bool) {
	s = strings.Trim(s, phpTrim)
	slash := strings.IndexByte(s, '/')
	if slash < 0 {
		return "", "", false
	}
	// The revision, timestamp and package id end the reference.
	if end := strings.IndexAny(s[slash:], "#%:"); end >= 0 {
		s = s[:slash+end]
	}
	m := ref.FindStringSubmatch(s)
	if m == nil {
		return "", "", false
	}
	return asciiLower(m[1]), m[2], true
}

func lock(content []byte) []Package {
	malformed := []Package{{Name: "conan.lock", UncheckedReason: reasonMalformed}}
	if !utf8.Valid(content) {
		return malformed
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(content, &top) != nil {
		return malformed
	}
	type reference struct {
		ref string
		dev bool
	}
	var refs []reference
	var graph map[string]json.RawMessage
	_ = json.Unmarshal(top["graph_lock"], &graph)
	ids, nodes, isNodes := ordered(graph["nodes"])
	requires, isRequires := values(top["requires"])
	buildRequires, isBuildRequires := values(top["build_requires"])
	switch {
	case isNodes:
		// Conan 1 (lock version 0.4): node "0" is the project itself.
		for i, v := range nodes {
			var node map[string]json.RawMessage
			var r, context string
			if ids[i] == "0" || json.Unmarshal(v, &node) != nil || isNull(node["ref"]) || json.Unmarshal(node["ref"], &r) != nil {
				continue
			}
			_ = json.Unmarshal(node["context"], &context)
			refs = append(refs, reference{r, context == "build"})
		}
	case isRequires || isBuildRequires:
		// Conan 2 (lock version 0.5): python_requires and config_requires aren't libraries.
		for _, list := range []struct {
			refs []json.RawMessage
			dev  bool
		}{{requires, false}, {buildRequires, true}} {
			for _, v := range list.refs {
				var r string
				if !isNull(v) && json.Unmarshal(v, &r) == nil {
					refs = append(refs, reference{r, list.dev})
				}
			}
		}
	default:
		return malformed
	}
	packages := make([]Package, 0, len(refs))
	for _, r := range refs {
		if name, version, ok := Ref(r.ref); ok {
			packages = append(packages, pkg(name, version, r.dev, nil))
		} else {
			packages = append(packages, Package{Name: shown(r.ref), IsDev: r.dev, UncheckedReason: reasonMalformed})
		}
	}
	return merged(packages)
}

func text(content string) []Package {
	var packages []Package
	direct := true
	var dev *bool // nil: a section that names no requirements ([generators], [options], ...)
	for _, line := range lines(content) {
		line = strings.Trim(line, phpTrim)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if m := section.FindStringSubmatch(line); m != nil {
			dev = nil
			if d, ok := kinds[asciiLower(strings.Trim(m[1], phpTrim))]; ok {
				dev = &d
			}
			continue
		}
		if dev != nil {
			if name, version, ok := Ref(line); ok {
				packages = append(packages, pkg(name, version, *dev, &direct))
			} else {
				packages = append(packages, Package{Name: shown(line), IsDev: *dev, IsDirect: &direct, UncheckedReason: reasonMalformed})
			}
		}
	}
	return merged(packages)
}

func python(content string) []Package {
	// Comment lines out (a commented requirement isn't one); a # after code stays (it may be inside a string).
	all := lines(content)
	for i, l := range all {
		if strings.HasPrefix(strings.TrimLeft(l, phpTrim), "#") {
			all[i] = ""
		}
	}
	source := strings.Join(all, "\n")
	var packages []Package
	direct := true
	for _, m := range call.FindAllStringSubmatchIndex(source, -1) {
		end := m[1]
		var dev bool
		var texts []string
		if m[2] >= 0 {
			// self.requires("zlib/1.3", ...): the first argument.
			dev = kinds[source[m[2]:m[3]]]
			texts = []string{until(source, end, true)}
		} else {
			if end < len(source) && source[end] == '=' {
				continue // "requires == x": a comparison
			}
			// requires = "a/1", "b/2" or a tuple or list of them, maybe over several lines.
			dev = kinds[source[m[4]:m[5]]]
			value := until(source, end, false)
			if texts = literals(value); texts == nil {
				texts = []string{value}
			}
		}
		for _, t := range texts {
			t = strings.Trim(t, phpTrim)
			if literal.MatchString(t) {
				inner := t[strings.IndexByte(t, t[len(t)-1])+1 : len(t)-1]
				// Other strings of a requirement tuple ("override", "private") aren't references, and
				// "protobuf/<host_version>" is the host requirement's own version, listed already.
				if name, version, ok := Ref(inner); ok && version != "<host_version>" {
					packages = append(packages, pkg(name, version, dev, &direct))
				}
			} else if t != "" {
				name := shown(t)
				if n := dynamic.FindStringSubmatch(t); n != nil {
					name = asciiLower(n[1])
				}
				packages = append(packages, Package{Name: name, IsDev: dev, IsDirect: &direct, UncheckedReason: reasonDynamic})
			}
		}
	}
	return merged(packages)
}

// until is the source from start to the end of one Python expression: a call's first argument (up to a "," or ")"
// outside brackets and strings), else an assignment's value (a bracketed one to its closing bracket, else the line).
func until(source string, start int, argument bool) string {
	depth := 0
	var quote byte
	i := start
	for i < len(source) && !argument && (source[i] == ' ' || source[i] == '\t') {
		i++
	}
	bracketed := !argument && i < len(source) && (source[i] == '(' || source[i] == '[')
	for ; i < len(source); i++ {
		c := source[i]
		if quote != 0 {
			switch c {
			case '\\':
				i++
			case quote, '\n':
				quote = 0
			}
			continue
		}
		switch {
		case c == '"' || c == '\'':
			quote = c
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			if depth == 0 {
				return source[start:i] // the call's closing parenthesis
			}
			depth--
			if bracketed && depth == 0 {
				return source[start : i+1]
			}
		case depth == 0 && (argument && c == ',' || !argument && c == '\n'):
			return source[start:i]
		}
	}
	if i > len(source) { // a backslash ending the source
		i = len(source)
	}
	return source[start:i]
}

// literals is the strings of an assignment's value made only of string literals, commas and brackets; nil when it
// holds anything else (a variable, a call, an f-string). A literal is "..." or '...' (maybe r-prefixed) without
// escapes or newlines, not preceded by a word character (the PHP's lookbehind).
func literals(value string) []string {
	found := []string{}
	var remainder strings.Builder
	last := 0
	for i := 0; i < len(value); i++ {
		if i > 0 && isWord(value[i-1]) {
			continue
		}
		start := i
		if value[i] == 'r' || value[i] == 'R' {
			i++
		}
		end := quoted(value, i)
		if end < 0 {
			i = start
			continue
		}
		remainder.WriteString(value[last:start])
		found = append(found, value[start:end])
		last = end
		i = end - 1
	}
	remainder.WriteString(value[last:])
	if !rest.MatchString(remainder.String()) {
		return nil
	}
	return found
}

// quoted is the end of the quoted string starting at i, or -1.
func quoted(s string, i int) int {
	if i >= len(s) || s[i] != '"' && s[i] != '\'' {
		return -1
	}
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case s[i]:
			return j + 1
		case '\\', '\n':
			return -1
		}
	}
	return -1
}

func isWord(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func pkg(name, version string, dev bool, direct *bool) Package {
	p := Package{Name: name, Version: version, IsDev: dev, IsDirect: direct}
	if strings.HasPrefix(version, "[") {
		p.UncheckedReason = reasonRange
	}
	return p
}

// shown is what an unreadable requirement is listed as: its text on one line, at most 100 characters.
func shown(s string) string {
	s = strings.Trim(spaces.ReplaceAllString(s, " "), phpTrim)
	if utf8.RuneCountInString(s) > 100 {
		s = string([]rune(s)[:100])
	}
	return s
}

// merged keeps one entry per name and version, in the order first seen; a requirement that is also a build one is
// not dev.
func merged(packages []Package) []Package {
	out := []Package{}
	at := map[string]int{}
	for _, p := range packages {
		key := p.Name + "\x00" + p.Version
		if i, ok := at[key]; ok {
			out[i].IsDev = out[i].IsDev && p.IsDev
			continue
		}
		at[key] = len(out)
		out = append(out, p)
	}
	return out
}

// lines splits like PHP's preg_split('/\r\n|\r|\n/').
func lines(s string) []string {
	return strings.Split(strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n"), "\n")
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func isNull(raw json.RawMessage) bool {
	return raw == nil || string(bytes.TrimSpace(raw)) == "null"
}

// ordered is a JSON array's or object's values in document order (PHP keeps an object's order), with the object's
// keys (an array's are its indexes); ok false for anything else.
func ordered(raw json.RawMessage) (keys []string, values []json.RawMessage, ok bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, nil, false
	}
	if raw[0] == '[' {
		if json.Unmarshal(raw, &values) != nil {
			return nil, nil, false
		}
		for i := range values {
			keys = append(keys, strconv.Itoa(i))
		}
		return keys, values, true
	}
	if raw[0] != '{' {
		return nil, nil, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if _, err := d.Token(); err != nil {
		return nil, nil, false
	}
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return nil, nil, false
		}
		var v json.RawMessage
		if err := d.Decode(&v); err != nil {
			return nil, nil, false
		}
		keys = append(keys, k.(string))
		values = append(values, v)
	}
	return keys, values, true
}

// values is ordered without the keys.
func values(raw json.RawMessage) ([]json.RawMessage, bool) {
	_, v, ok := ordered(raw)
	return v, ok
}
