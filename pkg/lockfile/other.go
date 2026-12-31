package lockfile

import (
	"regexp"
	"strings"
)

var (
	gemSpec      = regexp.MustCompile(`^(.*?)(?: \(([^-]*)(?:-(.*))?\))?(!)?$`)
	gemSection   = regexp.MustCompile(`^\S`)
	gradleLine   = regexp.MustCompile(`^([^:#=\s]+:[^:=\s]+):([^:=\s]+)=(.*)$`)
	gradleTestRe = regexp.MustCompile(`(?i)test`)
)

// parseGemfileLock: GEM section gems (GIT and PATH skipped), direct = DEPENDENCIES, dev unknown, platform variants
// ("nokogiri (1.11.0-x86_64-linux)") as one version.
func parseGemfileLock(content []byte) ([]Package, error) {
	type spec struct{ name, version string }
	var specs []spec
	seen := map[string]bool{}
	direct := map[string]bool{}
	section := ""
	// Every requirement line counts as a link, resolved or not (DEPENDENCIES, and a GEM spec's own dependencies).
	links := 0
	inSpec := false
	for _, line := range reqLineBreak.Split(string(content), -1) {
		if phpTrim(line) == "" {
			continue
		}
		if gemSection.MatchString(line) {
			section = phpTrim(line)
			inSpec = false
			continue
		}
		// Bundler's NAME_VERSION: an indent of exactly 2, 4 or 6 spaces.
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent != 2 && indent != 4 && indent != 6 {
			continue
		}
		m := gemSpec.FindStringSubmatch(line[indent:])
		if m == nil {
			continue
		}
		name, version := m[1], m[2]
		switch {
		case section == "DEPENDENCIES" && indent == 2:
			if err := link(&links, "Gemfile.lock", 1); err != nil {
				return nil, err
			}
			direct[name] = true
		case section == "GEM" && indent == 4 && version != "":
			if key := name + "\x00" + version; !seen[key] {
				seen[key] = true
				specs = append(specs, spec{name, version})
			}
			if err := assertEntries(len(specs), "Gemfile.lock"); err != nil {
				return nil, err
			}
			inSpec = true
		case section == "GEM" && indent == 6 && inSpec:
			if err := link(&links, "Gemfile.lock", 1); err != nil {
				return nil, err
			}
		case indent == 4:
			inSpec = false
		}
	}
	packages := make([]Package, 0, len(specs))
	for _, s := range specs {
		packages = append(packages, Package{RubyGems, s.name, s.version, nil, boolPtr(direct[s.name]), false})
	}
	return packages, nil
}

// parseNuGetLock: every target framework's packages, "Project" entries skipped, direct = "Direct", dev unknown.
func parseNuGetLock(content []byte) ([]Package, error) {
	lock, err := decodeJSON(content, "packages.lock.json")
	if err != nil {
		return nil, err
	}
	var packages []Package
	count := 0
	for _, framework := range entries(get(lock, "dependencies")) {
		if count += len(entries(framework.value)); count > maxPackages {
			return nil, assertEntries(count, "packages.lock.json")
		}
		for _, e := range entries(framework.value) {
			kind := strOr(get(e.value, "type"), "")
			version, ok := str(get(e.value, "resolved"))
			if kind == "Project" || !ok {
				continue
			}
			packages = append(packages, Package{NuGet, e.key, version, nil, boolPtr(kind == "Direct"), false})
		}
	}
	return packages, nil
}

// parseGradleLockfile: "group:artifact:version=configurations"; dev when every configuration is a test one.
func parseGradleLockfile(content []byte) ([]Package, error) {
	var packages []Package
	for _, line := range reqLineBreak.Split(string(content), -1) {
		m := gradleLine.FindStringSubmatch(phpTrim(line))
		if m == nil {
			continue
		}
		var configurations []string
		for _, c := range strings.Split(m[3], ",") {
			if c = phpTrim(c); c != "" {
				configurations = append(configurations, c)
			}
		}
		var isDev *bool
		if len(configurations) > 0 {
			dev := true
			for _, c := range configurations {
				dev = dev && gradleTestRe.MatchString(c)
			}
			isDev = boolPtr(dev)
		}
		packages = append(packages, Package{Maven, m[1], m[2], isDev, nil, false})
		if err := assertEntries(len(packages), "gradle.lockfile"); err != nil {
			return nil, err
		}
	}
	return packages, nil
}
