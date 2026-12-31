// Package redact takes credentials out of URLs before they are sent or printed.
package redact

import (
	"regexp"
	"strings"
)

var (
	urls = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>]*`)
	port = regexp.MustCompile(`^[0-9]*$`)
	// commit: the only fragment kept ("#<sha>", yarn's "#commit=<sha>"), it says which code a lockfile pins.
	commit = regexp.MustCompile(`^#(?:commit=)?[0-9a-f]{7,64}$`)
	// noScheme: "user:password@host/path", which no tool should accept but people write.
	noScheme = regexp.MustCompile(`^[^\s/@:]+:[^\s/@]*@`)
)

// Text returns s with the user name, password, query and fragment of every URL in it dropped.
func Text(s string) string {
	if !strings.Contains(s, "://") {
		return s
	}
	return urls.ReplaceAllStringFunc(s, func(u string) string {
		scheme, rest, _ := strings.Cut(u, "://")
		end := strings.IndexAny(rest, "/?#")
		if end < 0 {
			end = len(rest)
		}
		authority := rest[:end]
		if at := strings.LastIndexByte(authority, '@'); at >= 0 {
			rest = rest[at+1:]
		} else if colon := strings.LastIndexByte(authority, ':'); colon >= 0 && !strings.HasPrefix(authority, "[") && !port.MatchString(authority[colon+1:]) {
			// No port: a password with an unescaped "/", "?" or "#", or one cut off before its "@".
			if at := strings.LastIndexByte(rest, '@'); at >= 0 {
				rest = rest[at+1:]
			} else {
				rest = rest[end:]
			}
		}
		if tail := strings.IndexAny(rest, "?#"); tail >= 0 {
			fragment := ""
			if hash := strings.IndexByte(rest, '#'); hash >= 0 && commit.MatchString(rest[hash:]) {
				fragment = rest[hash:]
			}
			rest = rest[:tail] + fragment
		}
		return scheme + "://" + rest
	})
}

// Repository is Text for a string known to be a repository's address: also without a scheme.
func Repository(s string) string {
	if !strings.Contains(s, "://") {
		return noScheme.ReplaceAllString(s, "")
	}
	return Text(s)
}
