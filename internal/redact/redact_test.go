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
		"user:pw@host/a": "host/a", "git@host:a/b": "git@host:a/b", "host:a/b": "host:a/b", "/srv/a": "/srv/a", "https://u@h/a": "https://h/a",
	} {
		if got := Repository(in); got != want {
			t.Errorf("Repository(%q) = %q, want %q", in, got, want)
		}
	}
}
