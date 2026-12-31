// Package ospkg reads the installed OS packages of a root file system (Debian, Ubuntu, Alpine). It mirrors the web
// dashboard's paste parser (web/frontend/src/inventory/paste.ts), which is the source of truth: testdata holds its
// parity cases.
package ospkg

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// SupportedRelease matches the releases the server scans (the web's SUPPORTED_RELEASE).
var SupportedRelease = regexp.MustCompile(`^(Debian:(12|13)|Ubuntu:(22\.04|24\.04|26\.04):LTS|Alpine:v\d+\.\d+)$`)

// rpmFamilies are os-release ID or ID_LIKE words of rpm-based distributions.
var rpmFamilies = []string{"rhel", "fedora", "centos", "rocky", "almalinux", "ol", "amzn", "suse", "opensuse", "sles"}

const covered = "we cover Debian 12 and 13, Ubuntu 22.04, 24.04 and 26.04 LTS, and Alpine"

// Field is the value of KEY= in os-release content, quotes optional, like paste.ts: the first line that matches
// ^KEY=("?)([^"\n]*)\1\s*$ wins.
func Field(content, key string) (string, bool) {
	for _, line := range strings.Split(content, "\n") {
		rest, ok := strings.CutPrefix(line, key+"=")
		if !ok {
			continue
		}
		if quoted, ok := strings.CutPrefix(rest, `"`); ok {
			if value, tail, ok := strings.Cut(quoted, `"`); ok && strings.TrimSpace(tail) == "" {
				return value, true
			}
		} else if !strings.Contains(rest, `"`) {
			return rest, true
		}
	}
	return "", false
}

// Release is the ecosystem os-release names ("Debian:12", "Ubuntu:24.04:LTS", "Alpine:v3.21"), "" when it names none.
// It doesn't check SupportedRelease.
func Release(content string) string {
	id, okID := Field(content, "ID")
	version, okVersion := Field(content, "VERSION_ID")
	if !okID || !okVersion {
		return ""
	}
	major, minor, _ := strings.Cut(version, ".")
	minor, _, _ = strings.Cut(minor, ".")
	switch id {
	case "debian":
		return "Debian:" + major
	case "ubuntu":
		// LTS releases are the even years' April ones (24.04).
		lts := ""
		if n, err := strconv.Atoi(major); err == nil && n%2 == 0 && minor == "04" {
			lts = ":LTS"
		}
		return "Ubuntu:" + major + "." + minor + lts
	case "alpine":
		return "Alpine:v" + major + "." + minor
	}
	return ""
}

// rpmBased: os-release ID or ID_LIKE names an rpm distribution.
func rpmBased(content string) bool {
	id, _ := Field(content, "ID")
	like, _ := Field(content, "ID_LIKE")
	for _, word := range strings.Fields(id + " " + like) {
		if slices.Contains(rpmFamilies, word) {
			return true
		}
	}
	return false
}

// describe names the system for messages: PRETTY_NAME, else NAME, else ID.
func describe(content string) string {
	for _, key := range []string{"PRETTY_NAME", "NAME", "ID"} {
		if v, _ := Field(content, key); strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return "this system"
}

func rpmSkipped(name string) error {
	return fmt.Errorf("skipped: %s is rpm-based; Red Hat, Rocky, Alma and other rpm distributions are not supported yet", name)
}

// readFile reads a file inside root: symbolic links can't leave it (an absolute one in an exported image would
// otherwise read the machine running the CLI).
func readFile(root *os.Root, name string) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(f)
}

func exists(root *os.Root, name string) bool {
	_, err := root.Stat(name)
	return err == nil
}

// Host is the first line of etc/hostname and the running kernel (proc/sys/kernel/osrelease, what uname -r prints)
// under root; "" when absent.
func Host(rootPath string) (hostname, kernel string) {
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return "", ""
	}
	defer func() { _ = root.Close() }()
	if raw, err := readFile(root, "etc/hostname"); err == nil {
		first, _, _ := strings.Cut(string(raw), "\n")
		hostname = strings.TrimSpace(first)
	}
	if raw, err := readFile(root, "proc/sys/kernel/osrelease"); err == nil {
		kernel = strings.TrimSpace(string(raw))
	}
	return hostname, kernel
}

// osRelease reads etc/os-release, else usr/lib/os-release; "" with a nil error when neither exists.
func osRelease(root *os.Root) (string, error) {
	var failed error
	for _, name := range []string{"etc/os-release", "usr/lib/os-release"} {
		raw, err := readFile(root, name)
		if err == nil {
			return string(raw), nil
		}
		if failed == nil && !errors.Is(err, fs.ErrNotExist) {
			failed = fmt.Errorf("reading %s: %w", name, err)
		}
	}
	return "", failed
}
