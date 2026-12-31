// Package submodule reads git submodules as packages of the GIT ecosystem: each submodule's repository URL (from
// .gitmodules) and the commit the repository pins it to (the gitlink in .git/index). Only those two leave the
// machine. Parse matches the web app's App\Scan\Gitmodules (cases in testdata, copied from
// cve-monitor/web/backend/tests/Fixtures/gitmodules); URLs become package names through Name.
package submodule

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/trackmydeps/cli/internal/redact"
)

// Submodule is one declared submodule.
type Submodule struct {
	Path string `json:"path"`
	URL  string `json:"url"`
}

var (
	sectionRe = regexp.MustCompile(`(?i)^\[\s*submodule\s+"([^"]*)"\s*\]`)
	keyRe     = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9-]*)\s*=\s*(.*)$`)
	userinfo  = regexp.MustCompile(`(?i)^([a-z][a-z0-9+.-]*://)[^/@]*@`)

	scpUser   = regexp.MustCompile(`^[^@/]+@([^/:]+):(.+)$`)
	scpHost   = regexp.MustCompile(`^([^/:]+):(.+)$`)
	urlScheme = regexp.MustCompile(`^[a-z0-9+.-]+://`)
	portRe    = regexp.MustCompile(`^[ \t\n\v\f\r]*([+-]?)([0-9]+)`)
	dotGit    = regexp.MustCompile(`(\.git)?/*$`)
)

// Name is the one package name of a git repository: the engine's lookup key (RepoUrl::normalize), like the web
// app's App\Scan\Gitmodules::name (cases in testdata/names.json). Lower case throughout, scp-like "[user@]host:path"
// and any scheme as https://host/path, credentials, port, query and a trailing ".git" and slashes dropped
// ("git@GitHub.com:Madler/zlib.git" is "https://github.com/madler/zlib"). Without a host (a local path) it stays as
// written, lowered. Every GIT package name the CLI sends goes through it.
//
// Credentials go first: normalize, which stays identical to the server's, takes some malformed URLs (a "/" or "#" in a
// password) apart in the wrong place.
func Name(url string) string {
	return normalize(redact.Repository(strings.TrimSpace(url)))
}

func normalize(url string) string {
	url = asciiLower(strings.Trim(url, " \t\n\r\x00\x0b")) // PHP's strtolower(trim())
	// scp-like syntax: [user@]host:path (no scheme, no slash before the colon). The engine's PCRE pattern
	// "^(?:[^@/]+@)?([^/:]+):(?!//)(.+)$" backtracks to the parse without a user when "//" follows the colon; RE2 has
	// no lookahead, so both parses are tried in that order.
	for _, re := range []*regexp.Regexp{scpUser, scpHost} {
		if m := re.FindStringSubmatch(url); m != nil && !strings.HasPrefix(m[2], "//") {
			url = "https://" + m[1] + "/" + m[2]
			break
		}
	}
	host, path, ok := phpURL(url)
	if !ok {
		return url
	}
	return "https://" + host + dotGit.ReplaceAllString(path, "")
}

// phpURL is PHP's parse_url() host and path, as far as Name needs them: false where it gives no host (or fails).
func phpURL(url string) (host, path string, ok bool) {
	rest, found := "", false
	if m := urlScheme.FindString(url); m != "" {
		rest, found = url[len(m):], true
	} else if r, cut := strings.CutPrefix(url, "//"); cut {
		rest, found = r, true
	}
	if !found {
		return "", "", false
	}
	authority, tail := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, tail = rest[:end], rest[end:]
	}
	hostPort := authority[strings.LastIndexByte(authority, '@')+1:]
	host = hostPort
	// An IPv6 host is bracketed ("[::1]"): its colons aren't a port's, and only a port may follow it.
	colon := strings.LastIndexByte(hostPort, ':')
	if end := strings.LastIndexByte(hostPort, ']'); strings.HasPrefix(hostPort, "[") && end >= 0 {
		switch {
		case end+1 == len(hostPort):
			colon = -1
		case hostPort[end+1] != ':':
			return "", "", false
		default:
			colon = end + 1
		}
	}
	if colon >= 0 {
		// PHP reads up to 5 characters with strtol(): leading digits (after spaces and a sign) from 0 to 65535.
		if port := hostPort[colon+1:]; port != "" {
			m := portRe.FindStringSubmatch(port)
			if len(port) > 5 || m == nil {
				return "", "", false
			}
			if n, _ := strconv.Atoi(m[2]); n > 65535 || m[1] == "-" && n != 0 {
				return "", "", false
			}
		}
		host = hostPort[:colon]
	}
	if host == "" {
		return "", "", false
	}
	if strings.HasPrefix(tail, "/") {
		path = tail
		if q := strings.IndexAny(tail, "?#"); q >= 0 {
			path = tail[:q]
		}
	}
	return host, path, true
}

// asciiLower is PHP 8's strtolower: ASCII letters only.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// Parse returns the submodules a .gitmodules declares with a path and a URL (its Name), in file order. Relative URLs resolve against the superproject's URL (base), or are left out without one.
func Parse(content []byte, base string) []Submodule {
	var order []string
	keys := map[string]map[string]string{}
	section := ""
	inSection := false
	for _, line := range strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if m := sectionRe.FindStringSubmatch(line); m != nil {
			section, inSection = m[1], true
			if _, seen := keys[section]; !seen {
				keys[section] = map[string]string{}
				order = append(order, section)
			}
			continue
		}
		if strings.HasPrefix(line, "[") {
			inSection = false
			continue
		}
		if m := keyRe.FindStringSubmatch(line); inSection && m != nil {
			keys[section][strings.ToLower(m[1])] = value(m[2])
		}
	}
	out := []Submodule{}
	for _, name := range order {
		k := keys[name]
		if url, ok := resolveURL(k["url"], base); ok && k["path"] != "" {
			out = append(out, Submodule{Path: strings.Trim(k["path"], "/"), URL: url})
		}
	}
	return out
}

// value reads a git-config value: inline comments (# or ; outside quotes) dropped, quotes removed.
func value(raw string) string {
	var b strings.Builder
	quoted := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c == '"':
			quoted = !quoted
		case !quoted && (c == '#' || c == ';'):
			return strings.TrimSpace(b.String())
		case c == '\\' && i+1 < len(raw):
			i++
			b.WriteByte(raw[i])
		default:
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String())
}

func resolveURL(url, base string) (string, bool) {
	if url == "" {
		return "", false
	}
	if !strings.HasPrefix(url, "./") && !strings.HasPrefix(url, "../") {
		return Name(url), true
	}
	base = strings.TrimRight(userinfo.ReplaceAllString(base, "$1"), "/")
	if base == "" {
		return "", false
	}
	// Like git: "../" drops one path segment of the superproject's URL, "./" none.
	for {
		if rest, ok := strings.CutPrefix(url, "./"); ok {
			url = rest
		} else if rest, ok := strings.CutPrefix(url, "../"); ok {
			url = rest
			slash, colon := strings.LastIndexByte(base, '/'), strings.LastIndexByte(base, ':')
			if colon > slash {
				base = base[:colon+1] // scp-like "git@host:org": the colon stays
			} else {
				base = base[:max(slash, 0)]
			}
		} else {
			break
		}
	}
	if strings.HasSuffix(base, ":") {
		return Name(base + url), true
	}
	return Name(base + "/" + url), true
}

// Gitlinks reads the submodule entries (mode 160000) of a git index file (versions 2 to 4): path => pinned commit.
func Gitlinks(index []byte) (map[string]string, error) {
	if len(index) < 12 || string(index[:4]) != "DIRC" {
		return nil, errors.New("not a git index")
	}
	version := binary.BigEndian.Uint32(index[4:8])
	if version < 2 || version > 4 {
		return nil, fmt.Errorf("git index version %d is not supported", version)
	}
	count := binary.BigEndian.Uint32(index[8:12])
	out := map[string]string{}
	pos, previous := 12, ""
	for i := uint32(0); i < count; i++ {
		start := pos
		// ctime, mtime, dev, ino, mode, uid, gid, size (40 bytes), the SHA-1 (20), flags (2)
		if pos+62 > len(index) {
			return nil, errors.New("git index is cut short")
		}
		mode := binary.BigEndian.Uint32(index[pos+24 : pos+28])
		sha := hex.EncodeToString(index[pos+40 : pos+60])
		flags := binary.BigEndian.Uint16(index[pos+60 : pos+62])
		pos += 62
		if version >= 3 && flags&0x4000 != 0 {
			pos += 2 // extended flags
		}
		var name string
		if version == 4 {
			// The path is the previous one minus N trailing bytes, plus a NUL-terminated suffix.
			strip, n := offsetVarint(index[min(pos, len(index)):]) // extended flags may end past a cut file
			if n == 0 || strip < 0 || strip > len(previous) {
				return nil, errors.New("git index has a bad path")
			}
			pos += n
			end := indexByte(index, pos)
			if end < 0 {
				return nil, errors.New("git index is cut short")
			}
			name = previous[:len(previous)-strip] + string(index[pos:end])
			pos = end + 1
		} else {
			end := indexByte(index, pos)
			if end < 0 {
				return nil, errors.New("git index is cut short")
			}
			name = string(index[pos:end])
			// Entries are NUL-padded to a multiple of 8 bytes (at least one NUL).
			pos = start + (end-start+8)&^7
		}
		previous = name
		if mode&0o170000 == 0o160000 {
			out[name] = sha
		}
	}
	return out, nil
}

// offsetVarint decodes git's offset varint (index v4 path compression); n is 0 when the input ends first.
func offsetVarint(b []byte) (value, n int) {
	if len(b) == 0 {
		return 0, 0
	}
	c := b[0]
	value, n = int(c&127), 1
	for c&128 != 0 {
		if n >= len(b) || n > 8 {
			return 0, 0
		}
		c = b[n]
		n++
		value = ((value + 1) << 7) | int(c&127)
	}
	return value, n
}

func indexByte(b []byte, from int) int {
	for i := from; i < len(b); i++ {
		if b[i] == 0 {
			return i
		}
	}
	return -1
}
