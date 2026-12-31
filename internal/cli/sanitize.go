package cli

import (
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/trackmydeps/cli/internal/binlib"
	"github.com/trackmydeps/cli/internal/redact"
	"github.com/trackmydeps/cli/internal/upload"
	"github.com/trackmydeps/cli/pkg/lockfile"
)

// checkURL returns why CVE_MONITOR_URL can't be used, "" when it can. The value itself is never printed: it may hold a
// password. Plain http would send the token readable by anyone on the way, so it is only for this machine.
func checkURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Scheme != "https" && u.Scheme != "http" {
		return "CVE_MONITOR_URL is not a valid address; it looks like https://trackmydeps.com."
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "CVE_MONITOR_URL must be a plain address, without a user name, a password, a query or a fragment."
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme == "http" && !strings.EqualFold(u.Hostname(), "localhost") && (ip == nil || !ip.IsLoopback()) {
		return "CVE_MONITOR_URL must start with https://: over http:// anyone on the way could read the token. Plain http works only for localhost, 127.0.0.0/8 and ::1."
	}
	return ""
}

const (
	reasonRejected    = "file-rejected"
	reasonLocalPath   = "git-local-path"
	reasonRelativeURL = "submodule-relative-url"
	reasonNoCheckout  = "submodule-no-checkout"
	reasonPackageURL  = "package-url"
)

var (
	localRepo  = regexp.MustCompile(`(?i)^(?:/|~|\.\.?[/\\]|\\|file:|[a-z]:[/\\]|https://[a-z](?:/|$))`)
	localFile  = regexp.MustCompile(`(?i)(?:^|@)((?:file|link|portal):)(?:/|~|[a-z]:[/\\]).*$`)
	plainName  = regexp.MustCompile(`^(?:@[^@/:?#\s\\]+/)?[^@:?#\s\\]+$`)
	mavenName  = regexp.MustCompile(`^[^@/:?#\s\\]+:[^@/:?#\s\\]+$`)
	separators = regexp.MustCompile(`[/\\]+`)
)

// sanitize takes what must never leave out of the payload, whatever parser it came through: credentials in URLs and
// paths of this machine. Every upload and every --dry-run goes through it.
func sanitize(p *upload.Payload) {
	p.Project.Name = redact.Value(p.Project.Name)
	if p.Project.Branch != nil {
		branch := redact.Text(*p.Project.Branch)
		p.Project.Branch = &branch
	}
	for i := range p.Lockfiles {
		l := &p.Lockfiles[i]
		for j := range l.Packages {
			pkg := &l.Packages[j]
			if l.Ecosystem == "GIT" {
				pkg.Name, pkg.Version = redact.Repository(pkg.Name), redact.Text(pkg.Version)
			} else {
				pkg.Name, pkg.Version = redact.Value(pkg.Name), redact.Value(pkg.Version)
			}
			pkg.Declaration = redact.Text(pkg.Declaration)
			for k, source := range pkg.EvidenceSources {
				pkg.EvidenceSources[k] = redact.Text(source)
			}
			switch l.Ecosystem {
			case "GIT":
				if localRepo.MatchString(pkg.Name) {
					pkg.Name = lastPart(pkg.Name)
					if pkg.UncheckedReason == "" {
						pkg.UncheckedReason = reasonLocalPath
					}
				}
			case lockfile.Npm, lockfile.Packagist, lockfile.PyPI, lockfile.Go, lockfile.CratesIo, lockfile.RubyGems, lockfile.NuGet, lockfile.Maven:
				pkg.Version = localFile.ReplaceAllString(pkg.Version, "${1}")
				if pkg.UncheckedReason == "" && pkg.Name != lockfile.GoModIncompletePackage && !plainName.MatchString(pkg.Name) && (l.Ecosystem != lockfile.Maven || !mavenName.MatchString(pkg.Name)) {
					// A lockfile entry that is a URL or a path, taken apart in the wrong place: any part of it may be a token.
					pkg.Name, pkg.Version, pkg.UncheckedReason = "package named by a URL", "", reasonPackageURL
				}
			}
		}
	}
}

// lastPart is a local repository's folder name.
func lastPart(name string) string {
	parts := separators.Split(strings.TrimRight(name, `/\`), -1)
	last := strings.TrimSuffix(parts[len(parts)-1], ".git")
	if last == "" || strings.HasPrefix(last, "~") || strings.HasSuffix(last, ":") {
		return "local repository"
	}
	return last
}

// complete holds what each lockfile has at least when it is really one, however few packages it lists. A file without
// packages and without it ("{}", an empty file, a Git LFS pointer) was not read, so it isn't clean.
var complete = map[string]*regexp.Regexp{
	"composer.lock":      regexp.MustCompile(`"packages"\s*:`),
	"package-lock.json":  regexp.MustCompile(`"packages"\s*:|"dependencies"\s*:|"lockfileVersion"\s*:\s*1\b`),
	"yarn.lock":          regexp.MustCompile(`(?m)^# yarn lockfile v1|^__metadata:`),
	"pnpm-lock.yaml":     regexp.MustCompile(`(?m)^['"]?lockfileVersion['"]?\s*:`),
	"poetry.lock":        regexp.MustCompile(`(?m)^\[metadata\]`),
	"uv.lock":            regexp.MustCompile(`(?m)^version\s*=`),
	"Pipfile.lock":       regexp.MustCompile(`"_meta"\s*:|"default"\s*:`),
	"go.mod":             regexp.MustCompile(`(?m)^\s*module\b`),
	"Cargo.lock":         regexp.MustCompile(`(?m)^version\s*=|^\[\[package\]\]`),
	"Gemfile.lock":       regexp.MustCompile(`(?m)^(?:GEM|PATH|GIT|PLATFORMS|DEPENDENCIES)\s*$`),
	"packages.lock.json": regexp.MustCompile(`"dependencies"\s*:`),
	"gradle.lockfile":    regexp.MustCompile(`(?m)^empty=`),
}

// genericNames are folders a container or a CI job mounts any repository at: as project names they would mix up
// different projects.
var genericNames = map[string]bool{"/": true, ".": true, "src": true, "app": true, "work": true, "workdir": true, "workspace": true, "workspaces": true, "repo": true, "code": true, "project": true, "data": true, "mnt": true, "scan": true, "build": true, "builds": true, "source": true, "usr": true, "opt": true, "tmp": true, "home": true, "root": true}

// recovered runs read and turns a panic on a crafted file into an error: that file is reported as not checked. The
// panic's text is dropped, it may quote the file.
func recovered(read func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = fmt.Errorf("the file is damaged or was made to break the parser")
		}
	}()
	return read()
}

// ecosystemOf is the ecosystem an unread target is sent under.
func ecosystemOf(rel string) string {
	switch base := path.Base(rel); base {
	case "CMakeLists.txt", "meson.build", ".gitmodules":
		return "GIT"
	case "conan.lock", "conanfile.py", "conanfile.txt", "vcpkg.json":
		return binlib.Ecosystem
	}
	name, _ := lockfile.Filename(rel)
	return lockfile.EcosystemOf(name)
}
