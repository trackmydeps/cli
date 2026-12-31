// Package redact takes credentials out of URLs before they are sent or printed: user name and password, query and
// fragment. The web app's App\Scan\UrlSecrets does the same (cases in testdata/url-secrets.json, copied from
// cve-monitor/web/backend/tests/Fixtures).
package redact

import (
	"regexp"
	"strings"
)

// host is a name with a dot, and a port: what an address without a scheme needs to be told from other text.
const host = `[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?::[0-9]+)?`

var (
	// JSON in an error escapes its slashes ("https:\/\/").
	urls = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*:(?:\\*/){2,})([^\s"'<>]*)`)
	// port: digits, or a variable ("${PORT}").
	port = regexp.MustCompile(`^(?:[0-9]*|\$\{?\w+\}?)$`)
	// badPort: a port with something behind ("80.git"), which the server still reads.
	badPort = regexp.MustCompile(`^[0-9][\w.]{0,5}$`)
	// commit: the only fragment kept ("#<sha>", yarn's "#commit=<sha>"), it says which code a lockfile pins.
	commit = regexp.MustCompile(`^#(?:commit=)?[0-9a-f]{7,64}$`)

	words = regexp.MustCompile(`[^\s"'<>]+`)
	// "token@host.com/a", "user:password@host.com/a", "user:password@host.com:a"; not "git@host.com:a", which has none.
	tokenAt    = regexp.MustCompile(`^[^\s/@:]+@(` + host + `/)`)
	passwordAt = regexp.MustCompile(`^[^\s/@:]+:[^\s/]*@(` + host + `[/:])`)
	address    = regexp.MustCompile(`^(?:` + host + `|\$\{\w+\})/`)

	oneSlash = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]+):/([^/])`)
	userAt   = regexp.MustCompile(`^[^\s/@]+@`)
	// The same with a host of one word ("token@gitserver/a"), in a name or version. "npm:react@18.2.0" is none.
	shortAt = regexp.MustCompile(`^[^\s/@:]+(?::[^\s/]*)?@([A-Za-z][A-Za-z0-9.-]*(?::[0-9]+)?/)`)
)

// Text returns s without the credentials of the addresses in it, with a scheme or without.
func Text(s string) string {
	if !strings.ContainsAny(s, "@?#:") {
		return s
	}
	s = urls.ReplaceAllStringFunc(s, func(u string) string {
		m := urls.FindStringSubmatch(u)
		return m[1] + tail(authority(m[2]))
	})
	return words.ReplaceAllStringFunc(s, func(w string) string {
		if strings.Contains(w, ":/") || strings.Contains(w, `:\`) {
			return w
		}
		if short := tokenAt.ReplaceAllString(w, "$1"); short != w {
			w = short
		} else {
			w = passwordAt.ReplaceAllString(w, "$1")
		}
		if address.MatchString(w) {
			w = tail(w)
		}
		return w
	})
}

// Repository is Text for a string known to be a repository's address, whatever its form.
func Repository(s string) string {
	if strings.Contains(s, "@") {
		s = oneSlash.ReplaceAllString(s, "$1://$2")
	}
	s = Text(s)
	if strings.Contains(s, "://") {
		return s
	}
	return tail(userAt.ReplaceAllString(s, ""))
}

// Value is Text for a package's name or version, which may be an address on a host of one word ("token@gitserver/a").
func Value(s string) string {
	if strings.Contains(s, "@") {
		s = oneSlash.ReplaceAllString(s, "$1://$2")
	}
	s = Text(s)
	if strings.Contains(s, "://") {
		return s
	}
	if !strings.HasPrefix(s, "npm:") && !strings.HasPrefix(s, "jsr:") { // aliases: "npm:@types/node@1.2"
		s = shortAt.ReplaceAllString(s, "$1")
	}
	if at := strings.IndexByte(s, '?'); at >= 0 && strings.Contains(s[:at], "/") {
		s = s[:at]
	}
	return s
}

// authority is what follows "scheme://", without its user name and password.
func authority(rest string) string {
	end := strings.IndexAny(rest, `/\?#`)
	if end < 0 {
		end = len(rest)
	}
	head := rest[:end]
	if at := strings.LastIndexByte(head, '@'); at >= 0 {
		return rest[at+1:]
	}
	colon := strings.LastIndexByte(head, ':')
	if colon < 0 || strings.HasPrefix(head, "[") || port.MatchString(head[colon+1:]) {
		return rest
	}
	// No port: a password with an unescaped "/", "?" or "#", or one cut off before its "@".
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		return rest[at+1:]
	}
	if badPort.MatchString(head[colon+1:]) {
		return rest
	}
	return rest[end:]
}

// tail drops the query and the fragment, unless it names a commit.
func tail(s string) string {
	end := strings.IndexAny(s, "?#")
	if end < 0 {
		return s
	}
	fragment := ""
	if hash := strings.IndexByte(s, '#'); commit.MatchString(s[max(hash, 0):]) {
		fragment = s[hash:]
	}
	return s[:end] + fragment
}
