package lockfile

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

var (
	goIndirect  = regexp.MustCompile(`//\s*indirect\b`)
	goComment   = regexp.MustCompile(`//.*$`)
	goBlock     = regexp.MustCompile(`^(\w+)\s*\($`)
	goWords     = regexp.MustCompile("\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`|\\S+")
	goToolchain = regexp.MustCompile(`^go(\d+)\.(\d+)(?:\.(\d+))?(?:(rc|beta)(\d+))?$`)
	goMinor     = regexp.MustCompile(`^(\d+)\.(\d+)`)
)

// GoModIncomplete is the unchecked reason of the modules a go.mod below go 1.17 leaves out, and GoModIncompletePackage
// the name of the one entry that stands for them (the engine's GoModParser::INCOMPLETE, Scanner::INCOMPLETE_PACKAGE).
const (
	GoModIncomplete        = "go-mod-incomplete"
	GoModIncompletePackage = "transitive modules"
)

// Incomplete is why a lockfile's packages are not every package of the build, "" when they are (the engine's
// LockfileParser::incomplete): a go.mod below go 1.17, or without a go directive (Go then assumes 1.16), lists only
// the modules the project requires itself; from go 1.17 on (pruned module graph) it lists every one.
func Incomplete(filename string, content []byte) string {
	if filename != "go.mod" {
		return ""
	}
	requires, _, goVersion, _, err := readGoMod(withoutBOM(content))
	if err != nil || len(requires) == 0 {
		return ""
	}
	if goVersion != nil {
		if m := goMinor.FindStringSubmatch(*goVersion); m != nil {
			if major, minor := digits(m[1]), digits(m[2]); major > 1 || major == 1 && minor >= 17 {
				return ""
			}
		}
	}
	return GoModIncomplete
}

// digits is PHP's (int) of a string of digits: past the largest int it stays there.
func digits(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return math.MaxInt64
	}
	return n
}

type goRequire struct {
	path, version string
	indirect      bool
}

// parseGoMod reads a tidied go.mod: requires ("// indirect" = transitive), replaces, and the toolchain as "stdlib".
func parseGoMod(content []byte) ([]Package, error) {
	requires, replaces, goVersion, toolchain, err := readGoMod(content)
	if err != nil {
		return nil, err
	}

	var packages []Package
	stdlib := goStdlib(toolchain)
	minimum := stdlib == nil
	if stdlib == nil && goVersion != nil {
		v := "go" + *goVersion
		stdlib = goStdlib(&v)
	}
	if stdlib != nil {
		packages = append(packages, Package{Go, "stdlib", *stdlib, nil, boolPtr(true), minimum})
	}
	for _, r := range requires {
		replacement, ok := replaces[r.path+"\x00"+r.version]
		if !ok {
			replacement, ok = replaces[r.path+"\x00"]
		}
		if ok {
			if replacement[1] == nil {
				continue // replaced by a local directory
			}
			r.path, r.version = *replacement[0], *replacement[1]
		}
		packages = append(packages, Package{Go, r.path, r.version, nil, boolPtr(!r.indirect), false})
	}
	return packages, nil
}

// readGoMod: the requires (before replaces apply), replaces, go and toolchain directives, like the engine's read().
func readGoMod(content []byte) (requires []goRequire, replaces map[string][2]*string, goVersion, toolchain *string, err error) {
	replaces = map[string][2]*string{}
	block := ""
	for _, raw := range reqLineBreak.Split(string(content), -1) {
		indirect := goIndirect.MatchString(raw)
		line := phpTrim(goComment.ReplaceAllString(raw, ""))
		if line == "" {
			continue
		}
		var words []string
		directive := block
		switch {
		case block != "":
			if line == ")" {
				block = ""
				continue
			}
			words = goSplit(line)
		case goBlock.MatchString(line):
			block = goBlock.FindStringSubmatch(line)[1]
			continue
		default:
			if words = goSplit(line); len(words) == 0 {
				continue // only characters Go's \s knows and trim() doesn't: a form feed
			}
			directive, words = words[0], words[1:]
			if len(words) > 0 {
				switch directive {
				case "go":
					goVersion = &words[0]
				case "toolchain":
					toolchain = &words[0]
				}
			}
		}
		if err := goAdd(directive, words, indirect, &requires, replaces); err != nil {
			return nil, nil, nil, nil, err
		}
	}
	return requires, replaces, goVersion, toolchain, nil
}

// goAdd adds a require or replace line; both name a module, so both count toward maxPackages (345,000 replaces in
// 10 MB took the engine 205 MB).
func goAdd(directive string, words []string, indirect bool, requires *[]goRequire, replaces map[string][2]*string) error {
	switch directive {
	case "require":
		if len(words) >= 2 {
			*requires = append(*requires, goRequire{words[0], words[1], indirect})
			return assertEntries(len(*requires)+len(replaces), "go.mod")
		}
	case "replace":
		arrow := -1
		for i, w := range words {
			if w == "=>" {
				arrow = i
				break
			}
		}
		if arrow <= 0 {
			return nil
		}
		old, repl := words[:arrow], words[arrow+1:]
		key := old[0] + "\x00"
		if len(old) > 1 {
			key += old[1]
		}
		var value [2]*string
		path := ""
		if len(repl) > 0 {
			path = repl[0]
		}
		value[0] = &path
		if len(repl) > 1 {
			value[1] = &repl[1]
		}
		replaces[key] = value
		return assertEntries(len(*requires)+len(replaces), "go.mod")
	}
	return nil
}

// goSplit: words, quotes removed from both ends (PHP trim($w, '"`')).
func goSplit(line string) []string {
	words := goWords.FindAllString(line, -1)
	for i, w := range words {
		words[i] = strings.Trim(w, "\"`")
	}
	return words
}

// goStdlib: "go1.21.3" => "1.21.3", "go1.21" => "1.21.0", "go1.21rc1" => "1.21.0-rc.1".
func goStdlib(toolchain *string) *string {
	if toolchain == nil {
		return nil
	}
	m := goToolchain.FindStringSubmatch(*toolchain)
	if m == nil {
		return nil
	}
	patch := m[3]
	if patch == "" {
		patch = "0"
	}
	v := fmt.Sprintf("%s.%s.%s", m[1], m[2], patch)
	if m[4] != "" {
		v += "-" + m[4] + "." + m[5]
	}
	return &v
}
