package discover

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/trackmydeps/cli/pkg/lockfile"
)

// Unchecked is one entry of a target sent as not checked: what it is (never what it says) and the reason.
type Unchecked struct{ Name, Reason string }

const (
	// ReasonUnpinned: a valid requirement whose name isn't sent (a bare name in an included file could be anything, a
	// token on a line of its own is a valid package name too) or that has none (a URL). Like every requirement
	// without an exact version it is only listed.
	ReasonUnpinned = "requirement-unpinned"
	// ReasonUnreadable: a line that is no requirement and no pip option.
	ReasonUnreadable = "requirement-unreadable"
	// ReasonInclude: a "-r" file that is missing, not a .txt or .in file, or can't be read.
	ReasonInclude = "include-unreadable"
)

// A requirements file goes through requirements() before the parser: it reads each line by pip's whole grammar and
// keeps the package name, an exact version and the "-r" references. The parser (kept identical to the server's) takes
// a line by its beginning, so PASSWORD=x would be a package named PASSWORD.
const (
	pyName    = `[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?`
	pyVersion = `(?:\$\{[A-Z0-9_]+\}|v?(?:\d+!)?\d+(?:\.\d+)*(?:[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview)[-_.]?\d*)?(?:-\d+|[-_.]?(?:post|rev|r)[-_.]?\d*)?(?:[-_.]?dev[-_.]?\d*)?(?:\.\*)?(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?)`
	pyClause  = `(?:===\s*[^\s;,()]+|(?:~=|==|!=|<=|>=|<|>)\s*(?i:` + pyVersion + `))`
	pyExtras  = `(?:\[\s*(?:` + pyName + `(?:\s*,\s*` + pyName + `)*)?\s*\])?`
	pyMarker  = `(?:python_version|python_full_version|python_implementation|os_name|os\.name|sys_platform|sys\.platform|platform_[a-z_]+|platform\.[a-z_]+|implementation_name|implementation_version|extra|extras|dependency_groups|"[^"]*"|'[^']*'|===|[<>=!~]=|<|>|and\b|or\b|not\b|in\b|\(|\))`
)

var (
	reqBreak       = regexp.MustCompile(`\r?\n`)
	reqCommentLine = regexp.MustCompile(`^[ \t\n\v\f\r]*#`)
	reqComment     = regexp.MustCompile(`(^|\s)#.*$`)
	reqInclude     = regexp.MustCompile(`^(?:-r|--requirement)(?:\s*=\s*|\s*)(\S+)$`)
	reqEditable    = regexp.MustCompile(`^(?:-e|--editable)(?:\s*=\s*|\s*)(\S+)`)
	reqOption      = regexp.MustCompile(`^(?:-[cifC]\s*\S|-[UZ](?:\s|$)|--(?:constraint|index-url|pypi-url|extra-index-url|no-index|find-links|no-binary|only-binary|prefer-binary|require-hashes|pre|all-releases|only-final|trusted-host|use-feature|hash|global-options?|install-options?|config-settings?|no-deps|no-build-isolation|use-pep517|no-use-pep517|process-dependency-links|always-unzip|use-wheel|no-use-wheel|allow-external|allow-unverified|allow-all-external|upgrade|no-cache-dir)(?:[=\s]|$))`)
	reqOptions     = regexp.MustCompile(`\s+(--?[A-Za-z].*)$`)
	reqURL         = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:/`)
	reqEgg         = regexp.MustCompile(`[#&]egg=(` + pyName + `)`)
	reqPath        = regexp.MustCompile(`^(?:\.|~|/|\\|[A-Za-z]:\\)|\.(?:whl|zip|tar\.gz|tgz|tar\.bz2|tar\.xz)(?:\[[^\]]*\])?$`)
	reqMarker      = regexp.MustCompile(`^(?:\s*` + pyMarker + `)+\s*$`)
	reqDirect      = regexp.MustCompile(`^(` + pyName + `)\s*` + pyExtras + `\s*@\s*(\S+)$`)
	reqNamed       = regexp.MustCompile(`^(` + pyName + `)\s*` + pyExtras + `\s*((?:` + pyClause + `(?:\s*,\s*` + pyClause + `)*\s*,?|\(\s*` + pyClause + `(?:\s*,\s*` + pyClause + `)*\s*\))?)$`)
	reqPinned      = regexp.MustCompile(`^===?\s*([A-Za-z0-9][A-Za-z0-9.!+_-]*)$`)
	drive          = regexp.MustCompile(`^[A-Za-z]:`)
)

type include struct {
	path string
	line int
}

// requirements reads a requirements file: what the parser gets (one plain line per requirement), its "-r" references,
// and the lines that aren't sent, by number. included: the file is only reached through a "-r".
func requirements(content []byte, included bool) (clean []byte, includes []include, unpinned, unreadable []int) {
	var out bytes.Buffer
	var joined strings.Builder
	start := 0
	content = bytes.TrimPrefix(content, []byte("\xEF\xBB\xBF"))
	for i, line := range reqBreak.Split(string(content)+"\n", -1) { // "\n": a continuation on the last line still ends
		if start == 0 {
			start = i + 1
		}
		if strings.HasSuffix(line, `\`) && !reqCommentLine.MatchString(line) {
			joined.WriteString(line[:len(line)-1] + " ")
			continue
		}
		joined.WriteString(line)
		full := strings.TrimSpace(reqComment.ReplaceAllString(joined.String(), ""))
		number := start
		joined.Reset()
		start = 0
		if full == "" {
			continue
		}
		name, version, kind := requirement(full)
		switch {
		case kind == isInclude:
			includes = append(includes, include{name, number})
			fmt.Fprintf(&out, "-r %s\n", name)
		case kind == isUnreadable:
			unreadable = append(unreadable, number)
		case kind == isIgnored:
		case name == "" || kind == isBare && included:
			unpinned = append(unpinned, number)
		case version != "":
			fmt.Fprintf(&out, "%s==%s\n", name, version)
		default:
			fmt.Fprintf(&out, "%s\n", name)
		}
	}
	return out.Bytes(), includes, unpinned, unreadable
}

type kind int

const (
	isUnreadable kind = iota
	isIgnored         // an option, or the project's own code (a local path)
	isInclude         // name is the file
	isBare            // only a name
	isNamed           // a name with a version, a range or a URL; name is empty for a URL that gives none
)

func requirement(line string) (name, version string, k kind) {
	if m := reqInclude.FindStringSubmatch(line); m != nil {
		return strings.Trim(m[1], `"'`), "", isInclude
	}
	if m := reqEditable.FindStringSubmatch(line); m != nil {
		if target := strings.Trim(m[1], `"'`); reqURL.MatchString(target) {
			return egg(target), "", isNamed
		}
		return "", "", isIgnored
	}
	if strings.HasPrefix(line, "-") {
		if reqOption.MatchString(line) {
			return "", "", isIgnored
		}
		return "", "", isUnreadable
	}
	if m := reqOptions.FindStringSubmatch(line); m != nil {
		if !reqOption.MatchString(m[1]) {
			return "", "", isUnreadable
		}
		line = strings.TrimSpace(line[:len(line)-len(m[0])])
	}
	// In a URL a marker's ";" follows a space.
	separator := ";"
	if reqURL.MatchString(line) || reqDirect.MatchString(strings.TrimSpace(strings.SplitN(line, " ;", 2)[0])) {
		separator = " ;"
	}
	if before, marker, found := strings.Cut(line, separator); found {
		if !reqMarker.MatchString(marker) {
			return "", "", isUnreadable
		}
		line = strings.TrimSpace(before)
	}
	switch {
	case reqURL.MatchString(line):
		if strings.ContainsAny(line, " \t") {
			return "", "", isUnreadable
		}
		return egg(line), "", isNamed
	case reqPath.MatchString(line):
		return "", "", isIgnored
	}
	if m := reqDirect.FindStringSubmatch(line); m != nil {
		return m[1], "", isNamed
	}
	m := reqNamed.FindStringSubmatch(line)
	if m == nil {
		return "", "", isUnreadable
	}
	spec := strings.TrimSpace(m[2])
	if spec == "" {
		return m[1], "", isBare
	}
	if pin := reqPinned.FindStringSubmatch(spec); pin != nil {
		version = pin[1]
	}
	return m[1], version, isNamed
}

func egg(url string) string {
	if m := reqEgg.FindStringSubmatch(url); m != nil {
		return m[1]
	}
	return ""
}

// readRequirements fills Content, Includes and Unchecked of a requirements file: it follows the "-r" references
// (paths relative to the file naming them), at most lockfile.RequirementsMaxIncludes files. A referenced file that is
// scanned on its own is left out, so its packages aren't counted twice; one that can't be read is listed by the line
// naming it.
func (l *Lockfile) readRequirements(root *os.Root, content []byte, ignore []string, b *budget) error {
	l.Includes = map[string][]byte{}
	base := path.Dir(l.Path)
	note := func(file string, line int, reason string) {
		if len(file) > 200 { // the server takes names of 255 bytes
			file = "..." + strings.ToValidUTF8(file[len(file)-200:], "")
		}
		l.Unchecked = append(l.Unchecked, Unchecked{fmt.Sprintf("%s line %d", file, line), reason})
	}
	// read returns what the parser gets of one file and follows its includes; dir is its folder relative to base.
	var read func(file, dir string, content []byte, included bool) ([]byte, error)
	read = func(file, dir string, content []byte, included bool) ([]byte, error) {
		clean, includes, unpinned, unreadable := requirements(content, included)
		for _, line := range unpinned {
			note(file, line, ReasonUnpinned)
		}
		for _, line := range unreadable {
			note(file, line, ReasonUnreadable)
		}
		for _, ref := range includes {
			key := lockfile.NormalizePath(dir + ref.path)
			target := lockfile.NormalizePath(base + "/" + key)
			if _, seen := l.Includes[key]; seen {
				continue
			}
			if !followed(ref.path, target) || len(l.Includes) >= lockfile.RequirementsMaxIncludes {
				note(file, ref.line, ReasonInclude)
				continue
			}
			if _, name := lockfile.Filename(target); name && !Ignored(target, ignore) && !skipped(target) {
				// Scanned (or reported as a link) on its own, when it is there.
				if info, err := root.Lstat(filepath.FromSlash(target)); err != nil || info.IsDir() {
					note(file, ref.line, ReasonInclude)
				}
				continue
			}
			included, err := b.read(root, target)
			var tooLarge *TooLarge
			switch {
			case errors.As(err, &tooLarge):
				return nil, err
			case errors.Is(err, errOutside):
				l.Outside = append(l.Outside, target)
				note(file, ref.line, ReasonInclude)
				continue
			case err != nil && !errors.Is(err, fs.ErrPermission) && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, errNotRegular):
				return nil, err
			case err != nil || bytes.IndexByte(included, 0) >= 0:
				note(file, ref.line, ReasonInclude)
				continue
			}
			l.Includes[key] = nil // seen, before it includes itself
			sub := ""
			if slash := strings.LastIndexByte(key, '/'); slash >= 0 {
				sub = key[:slash+1]
			}
			if l.Includes[key], err = read(target, sub, included, true); err != nil {
				return nil, err
			}
		}
		return clean, nil
	}
	var err error
	l.Content, err = read(l.Path, "", content, false)
	return err
}

// followed: a "-r" reference that names a text file below the root. Never a hidden file (.env) or one of another type.
func followed(ref, target string) bool {
	name := strings.ToLower(path.Base(target))
	return !strings.Contains(ref, "://") && !strings.HasPrefix(ref, "/") && !strings.HasPrefix(ref, `\`) && !drive.MatchString(ref) &&
		target != ".." && !strings.HasPrefix(target, "../") && !strings.HasPrefix(name, ".") &&
		(strings.HasSuffix(name, ".txt") || strings.HasSuffix(name, ".in"))
}

// skipped reports whether a folder of rel is one the walk doesn't enter.
func skipped(rel string) bool {
	parts := strings.Split(path.Dir(rel), "/")
	for _, dir := range parts {
		if skippedDir(dir) {
			return true
		}
	}
	return false
}
