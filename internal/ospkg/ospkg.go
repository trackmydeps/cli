package ospkg

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Inventory is what Read finds: the release and its source packages, encoded like the web's parity goldens.
type Inventory struct {
	// Manager is "dpkg" or "apk", the upload's path label.
	Manager   string    `json:"-"`
	Ecosystem string    `json:"ecosystem"`
	Packages  []Package `json:"packages"`
}

// Package is a source (Alpine: origin) package with the installed binary packages built from it.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// UncheckedReason: dpkg-no-version for a dpkg package on disk without a version (the web's DPKG_NO_VERSION).
	UncheckedReason string   `json:"uncheckedReason,omitempty"`
	Binaries        []string `json:"binaries"`
}

// installed is one binary package and the source package it was built from.
type installed struct{ binary, source, version string }

// Read finds the release and the installed packages of the root file system at rootPath. Its errors are messages
// for the user (the CLI adds "Nothing was sent."): unsupported systems are reported, never guessed.
func Read(rootPath string) (Inventory, error) {
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return Inventory{}, fmt.Errorf("--root %s: %w", rootPath, err)
	}
	defer func() { _ = root.Close() }()

	content, err := osRelease(root)
	if err != nil {
		return Inventory{}, err
	}
	rpmDB := exists(root, "var/lib/rpm") || exists(root, "usr/lib/sysimage/rpm")
	if content == "" {
		if rpmDB {
			return Inventory{}, rpmSkipped("this system")
		}
		return Inventory{}, fmt.Errorf("skipped: no etc/os-release or usr/lib/os-release under %s, so the distribution is unknown; %s", rootPath, covered)
	}
	name := describe(content)
	if rpmBased(content) {
		return Inventory{}, rpmSkipped(name)
	}
	release := Release(content)
	if !SupportedRelease.MatchString(release) {
		if rpmDB {
			return Inventory{}, rpmSkipped(name)
		}
		return Inventory{}, fmt.Errorf("skipped: %s is not supported: %s", name, covered)
	}

	inventory := Inventory{Ecosystem: release, Manager: "dpkg"}
	database, parse := "var/lib/dpkg/status", parseDpkg
	if strings.HasPrefix(release, "Alpine:") {
		inventory.Manager, database, parse = "apk", "lib/apk/db/installed", parseApk
	}
	raw, err := readFile(root, database)
	if errors.Is(err, fs.ErrNotExist) {
		return Inventory{}, fmt.Errorf("%s under %s has no /%s: is --root the system's root file system?", name, rootPath, database)
	}
	if err != nil {
		return Inventory{}, fmt.Errorf("reading %s: %w", path.Join(rootPath, database), err)
	}
	inventory.Packages = parse(string(raw))
	if len(inventory.Packages) == 0 {
		return Inventory{}, fmt.Errorf("no installed packages in %s", path.Join(rootPath, database))
	}
	return inventory, nil
}

// bySource groups installed binaries by (source, version) in order of first appearance, binaries deduplicated.
func bySource(all []installed) []Package {
	index := map[string]int{}
	packages := []Package{}
	for _, i := range all {
		key := i.source + "\x00" + i.version
		n, ok := index[key]
		if !ok {
			n = len(packages)
			index[key] = n
			packages = append(packages, Package{Name: i.source, Version: i.version, Binaries: []string{}})
			if i.version == "" {
				packages[n].UncheckedReason = "dpkg-no-version"
			}
		}
		if !slices.Contains(packages[n].Binaries, i.binary) {
			packages[n].Binaries = append(packages[n].Binaries, i.binary)
		}
	}
	return packages
}

var (
	stanzaBreak = regexp.MustCompile(`\r?\n[ \t]*\r?\n`)
	lineBreak   = regexp.MustCompile(`\r?\n`)
	fieldLine   = regexp.MustCompile(`^([A-Za-z][\w-]*):[ \t]*(.*?)[ \t]*$`)
)

// stanzas are the "Field: value" lines of each blank-line separated stanza (dpkg status, apk installed); the first
// occurrence of a field wins, continuation lines are skipped.
func stanzas(content string) []map[string]string {
	var out []map[string]string
	for _, stanza := range stanzaBreak.Split(content, -1) {
		fields := map[string]string{}
		for _, line := range lineBreak.Split(stanza, -1) {
			if m := fieldLine.FindStringSubmatch(line); m != nil {
				if _, seen := fields[m[1]]; !seen {
					fields[m[1]] = m[2]
				}
			}
		}
		out = append(out, fields)
	}
	return out
}
