package redact

import "testing"

func TestText(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/a/b.git":                   "https://github.com/a/b.git",
		"https://user:pw@host/a?x=1#y":                 "https://host/a",
		"https://token@host":                           "https://host",
		"https://us@er:p@ss@host:8443/a":               "https://host:8443/a",
		"https://user:pa/ss@host/a":                    "https://host/a",
		"https://user:pa#ss@host/a":                    "https://host/a",
		"https://user:pa?ss@host/a":                    "https://host/a",
		"https://user:cutpassw":                        "https://",
		"https://[::1]:80/a":                           "https://[::1]:80/a",
		"https://[::1]/a":                              "https://[::1]/a",
		"https://host/@scope/pkg":                      "https://host/@scope/pkg",
		"git+ssh://git@host/a.git#0123456789abcdef":    "git+ssh://host/a.git#0123456789abcdef",
		"git+https://u:p@h/a.git#commit=0123456":       "git+https://h/a.git#commit=0123456",
		"https://h/a.git#ghp_token":                    "https://h/a.git",
		`Get "https://u:p@h/a?t=1": x and ftp://b@c/d`: `Get "https://h/a": x and ftp://c/d`,
		"no url, a@b:c":                                "no url, a@b:c",
	} {
		if got := Text(in); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"user:pw@host/a": "host/a", "token@host/a": "host/a", "host/a?token=x": "host/a", "host/a#token": "host/a", "git@host:a/b": "host:a/b", "https:/u:p@h/a": "https://h/a", "host:a/b": "host:a/b", "/srv/a": "/srv/a", "https://u@h/a": "https://h/a",
	} {
		if got := Repository(in); got != want {
			t.Errorf("Repository(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"token@host/a": "host/a", "token:@host/a": "host/a", "user:pw@host/a": "host/a", "user:p@ss@host:8080/a": "host:8080/a", "host/a?token=x": "host/a", "https:/u:p@h/a": "https://h/a",
		"npm:react@18.2.0": "npm:react@18.2.0", "npm:@types/node@1.2": "npm:@types/node@1.2", "@scope/pkg": "@scope/pkg", "1.2.3?": "1.2.3?", "acme/shop#2": "acme/shop#2",
		"Shop #2": "Shop #2", "github.com/a/b": "github.com/a/b", "1.0.0-beta+x@y": "1.0.0-beta+x@y",
	} {
		if got := Value(in); got != want {
			t.Errorf("Value(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Text("see token@host.com/a, u:p@h.cz:a and h.cz/a?t=x ok?"); got != "see host.com/a, h.cz:a and h.cz/a ok?" {
		t.Errorf("Text in a sentence: %q", got)
	}
}
