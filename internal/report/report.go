// Package report prints the server's findings for people.
package report

import (
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"unicode"
	"unicode/utf8"

	"github.com/trackmydeps/cli/internal/config"
	"github.com/trackmydeps/cli/internal/redact"
	"github.com/trackmydeps/cli/internal/upload"
)

// Table prints findings grouped by priority, informational, disputed and ignored ones last, then a summary line and the
// project link.
func Table(w io.Writer, result upload.Result) {
	var active, informational, disputed, ignored []upload.Finding
	for _, f := range result.Findings {
		switch {
		case f.Ignored:
			ignored = append(ignored, f)
		case f.Disputed:
			disputed = append(disputed, f)
		case f.Informational:
			informational = append(informational, f)
		default:
			active = append(active, f)
		}
	}

	priorities := slices.Clone(config.Priorities)
	for _, f := range active {
		if !slices.Contains(priorities, f.Priority) {
			priorities = append([]string{f.Priority}, priorities...) // a newer server's: first, and it fails like critical
		}
	}
	for _, priority := range priorities {
		var group []upload.Finding
		for _, f := range active {
			if f.Priority == priority {
				group = append(group, f)
			}
		}
		if len(group) > 0 {
			if priority == "" {
				priority = "no priority"
			}
			fmt.Fprintf(w, "\n%s (%d)\n", Clean(strings.ToUpper(priority)), len(group))
			findings(w, group)
		}
	}
	if len(informational) > 0 {
		fmt.Fprintf(w, "\nINFORMATIONAL (%d), listed for reference, never fail the build\n", len(informational))
		findings(w, informational)
	}
	if len(disputed) > 0 {
		fmt.Fprintf(w, "\nDISPUTED BY VERSION RANGES (%d), OSV's commit graph names them but the advisory's versions leave this release out, never fail the build\n", len(disputed))
		findings(w, disputed)
	}
	if len(ignored) > 0 {
		fmt.Fprintf(w, "\nIGNORED (%d), never fail the build\n", len(ignored))
		findings(w, ignored)
	}

	counts := make([]string, 0, len(config.Priorities))
	for _, p := range config.Priorities {
		counts = append(counts, fmt.Sprintf("%d %s", result.Summary[p], p))
	}
	incomplete := ""
	if n := Incomplete(result); n > 0 {
		incomplete = fmt.Sprintf(", but the check is INCOMPLETE: %d not checked, listed below", n)
	}
	fmt.Fprintf(w, "\n%s: %s%s\n", Clean(result.Project.Name), strings.Join(counts, ", "), incomplete)
	// Grouped by why: a failed lookup must never read like a clean or merely unpinned package.
	byReason := map[string][]string{}
	for _, u := range result.Unchecked {
		byReason[u.Reason] = append(byReason[u.Reason], u.Package)
	}
	for _, reason := range uncheckedOrder {
		if n := len(byReason[reason]); n > 0 {
			noun := "packages"
			if n == 1 {
				noun = "package"
			}
			fmt.Fprintf(w, "%d %s not checked %s\n", n, noun, uncheckedWhy[reason])
		}
	}
	for _, u := range result.Unchecked {
		if why, ok := leftOutWhy[u.Reason]; ok {
			fmt.Fprintf(w, "%s not checked %s\n", Clean(u.Package), why)
		}
	}
	for _, r := range namedWhy {
		var names []string
		for _, u := range result.Unchecked {
			if u.Reason == r.reason {
				name := u.Package
				if name == path.Base(u.LockfilePath) {
					name = u.LockfilePath // the whole file, not a package of it
				}
				names = append(names, strings.TrimSpace(name+" "+short(u.Version)))
			}
		}
		if n := len(names); n > 0 {
			fmt.Fprintf(w, "%d not checked (%s): %s\n", n, r.why, List(names))
		}
	}
	// A reason from a newer server: named as it is.
	var other []string
	// A fork pinned to a commit of its own: which library it looks like.
	var forks []string
	for _, u := range result.Unchecked {
		if u.Reason == "unmatched-fork" {
			forks = append(forks, repoPath(u.Package)+" (looks like "+repoPath(u.Like)+")")
		}
	}
	// A file the scanner refused: its path and the scanner's own reason, one line each.
	for _, u := range result.Unchecked {
		if u.Reason == "file-rejected" {
			why := "the scanner couldn't read it"
			if u.Error != "" {
				why += ": " + Clean(u.Error)
			}
			fmt.Fprintf(w, "%s not checked (%s), so none of its packages were; the last scan's findings stay until it can be read\n", Clean(u.LockfilePath), why)
		}
	}
	if n := len(forks); n > 0 {
		noun := "repositories"
		if n == 1 {
			noun = "repository"
		}
		fmt.Fprintf(w, "%d %s not checked (named like a library but pinned to a commit of its own, so the library's advisories can't be matched): %s\n", n, noun, Clean(strings.Join(forks, ", ")))
	}
	for reason := range byReason {
		if _, known := uncheckedWhy[reason]; !known && !slices.ContainsFunc(namedWhy, func(r named) bool { return r.reason == reason }) && leftOutWhy[reason] == "" && reason != "unmatched-fork" && reason != "file-rejected" {
			other = append(other, reason)
		}
	}
	sort.Strings(other)
	for _, reason := range other {
		fmt.Fprintf(w, "%d not checked (%s)\n", len(byReason[reason]), Clean(reason))
	}
	if n := len(result.Floating); n > 0 {
		pins := make([]string, 0, n)
		for _, f := range result.Floating {
			pins = append(pins, repoPath(f.Package)+" ("+tracks(f.Version)+")")
		}
		noun := "versions"
		if n == 1 {
			noun = "version"
		}
		fmt.Fprintf(w, "%d %s not determined (pinned to a branch or HEAD, so the code it builds changes without a project change): %s\n", n, noun, Clean(strings.Join(pins, ", ")))
	}
	if n := len(result.Private); n > 0 {
		repos := make([]string, 0, n)
		for _, p := range result.Private {
			repos = append(repos, repoPath(p.Package))
		}
		noun := "repositories"
		if n == 1 {
			noun = "repository"
		}
		fmt.Fprintf(w, "%d private %s, no advisory database covers private code: %s\n", n, noun, Clean(strings.Join(repos, ", ")))
	}
	// Prebuilt folders ("lib#Native") list unknown files; Conan and vcpkg list libraries NVD has no CPE of ours for.
	var files, libraries []string
	for _, u := range result.Unrecognized {
		if strings.HasSuffix(u.LockfilePath, "#Native") {
			files = append(files, u.Package)
		} else {
			libraries = append(libraries, u.Package)
		}
	}
	if n := len(files); n > 0 {
		noun := "binaries"
		if n == 1 {
			noun = "binary"
		}
		fmt.Fprintf(w, "%d unrecognized %s, no known library matches (in-house or not supported yet): %s\n", n, noun, Clean(strings.Join(files, ", ")))
	}
	if n := len(libraries); n > 0 {
		noun := "libraries"
		if n == 1 {
			noun = "library"
		}
		fmt.Fprintf(w, "%d %s without an advisory source, no NVD product we map covers them: %s\n", n, noun, Clean(strings.Join(libraries, ", ")))
	}
	if !result.Stored {
		fmt.Fprintln(w, "The project is disabled in trackmydeps: findings were checked but not stored, and no alerts went out.")
	}
	if result.Project.URL != "" {
		fmt.Fprintf(w, "Dashboard: %s\n", escape(result.Project.URL)) // the server's own link, its query included
	}
}

var uncheckedOrder = []string{"", "commit-query-failed", "fork-lookup-failed", "ref-lookup-failed", "ref-not-found", "short-commit", "advisory-range-unreadable", "cmake-variable", "cmake-archive-url", "cmake-not-git", "cmake-relative-url", "cmake-files-capped", "wrap-no-revision", "wrap-malformed", "wrap-local-url", "wrap-wrapdb", "wrap-file", "wrap-not-git", "wrap-redirect", "wrap-files-capped", "binary-no-version", "binary-version-conflict", "conan-range", "conan-dynamic", "conan-malformed", "vcpkg-no-baseline", "vcpkg-registry", "vcpkg-malformed", "dpkg-no-version", "kernel-builds-capped"}

var uncheckedWhy = map[string]string{
	"":                          "(no exact version)",
	"commit-query-failed":       "(OSV couldn't be asked about the pinned commit, scan again later)",
	"fork-lookup-failed":        "(GitHub or GitLab couldn't say whether the repository is a fork, scan again later)",
	"ref-lookup-failed":         "(the repository couldn't be read, scan again later)",
	"ref-not-found":             "(the pinned tag or branch no longer exists)",
	"short-commit":              "(an abbreviated commit no tag or branch points to: pin the full SHA)",
	"advisory-range-unreadable": "(an advisory's version range the server can't read decides whether this version is affected)",
	"cmake-variable":            "(the CMake pin comes from a variable known only at build time)",
	"cmake-archive-url":         "(an archive from a host other than GitHub or GitLab)",
	"cmake-not-git":             "(fetched from Subversion, Mercurial or CVS)",
	"cmake-relative-url":        "(a relative repository URL without an origin remote to resolve it)",
	"cmake-files-capped":        "(more CMake files than the server reads)",
	"wrap-no-revision":          "(a [wrap-git] without a revision, which Meson refuses: pin a tag or commit)",
	"wrap-malformed":            "(a wrap file Meson can't read)",
	"wrap-local-url":            "(a wrap whose url is a local path, not a repository)",
	"wrap-wrapdb":               "(a WrapDB wrap: not supported yet)",
	"wrap-file":                 "(a [wrap-file] archive download: not supported yet)",
	"wrap-not-git":              "(a Mercurial or Subversion wrap: not supported yet)",
	"wrap-redirect":             "(a redirect to a wrap inside a subproject Meson downloads)",
	"wrap-files-capped":         "(more wrap files than the server reads)",
	"binary-no-version":         "(a prebuilt library whose version nothing in it names)",
	"binary-version-conflict":   "(a prebuilt library whose strings, symbols or headers name different versions)",
	"conan-range":               "(a Conan version range, known only after Conan resolves it: commit a conan.lock)",
	"conan-dynamic":             "(a conanfile.py requirement that is computed, which can't be read without running the recipe)",
	"conan-malformed":           "(a Conan requirement or lock that couldn't be read)",
	"vcpkg-no-baseline":         "(a vcpkg dependency without a pinned version: no builtin-baseline, or the port is not in it)",
	"vcpkg-registry":            "(a vcpkg dependency from a registry other than microsoft/vcpkg)",
	"vcpkg-malformed":           "(a vcpkg.json that couldn't be read)",
	"dpkg-no-version":           "(dpkg lists the package as (partly) installed but names no version: run apt-get install -f, then check again)",
	"kernel-builds-capped":      "(too many kernel builds or kernel sources installed, and only the newest are checked: remove old kernels to check the rest)",
}

// leftOutWhy: reasons whose one entry names what was left out ("1,204 more git dependencies", "transitive
// modules") instead of a package.
var leftOutWhy = map[string]string{
	"git-dependencies-capped": "(a scan checks at most 500 git dependencies)",
	"go-mod-incomplete":       "(a go.mod below go 1.17, or without a go directive, lists only the modules the project requires itself, not the ones they pull in: run go mod tidy -go=1.17 to list them all)",
}

type named struct{ reason, why string }

// namedWhy: reasons whose entries are listed by name, since only the name says what to look at.
var namedWhy = []named{
	{"include-unreadable", "a -r file that is missing, a link out of the directory, or no .txt or .in file"},
	{"requirement-unreadable", "neither a requirement nor a pip option, so it wasn't sent"},
	{"requirement-unpinned", "no exact version, or a name in an included file, which isn't sent without a version"},
	{"package-url", "a lockfile entry named by a URL, which isn't sent"},
	{"git-local-path", "a repository on this machine, so there is nothing to look up"},
	{"submodule-relative-url", "a relative submodule URL without an origin remote to resolve it"},
	{"submodule-no-checkout", "a .gitmodules without the git checkout that names its submodules' commits, as in a vendored library"},
	{"binary-unreadable", "a prebuilt library that is damaged, over 512 MB or a Git LFS pointer: git lfs pull fetches those"},
	{"binaries-capped", "a scan reads at most 2,000 prebuilt libraries: leave folders out with --ignore"},
	{"targets-capped", "more dependency files than a scan reads"},
	{"git-capped", "more git dependencies than a scan checks"},
	{"kernel-without-advisory-data", "the server has no advisory data for this kernel package, so it may be vulnerable"},
	{"running-kernel-not-found", "the running kernel is none of the installed packages, as in a container or on WSL: check the host itself"},
	{"invalid-package-name", "not a name apt or apk packages have, so the package database may be damaged or tampered with"},
}

// Incomplete is how many entries of the result weren't checked, or not in a version that is known.
func Incomplete(result upload.Result) int { return len(result.Unchecked) + len(result.Floating) }

// List joins names for one line, at most 20 of them.
func List(names []string) string {
	const most = 20
	more := ""
	if n := len(names) - most; n > 0 {
		names, more = names[:most], fmt.Sprintf(", +%d more", n)
	}
	return Clean(strings.Join(names, ", ")) + more
}

// repoPath shortens a repository URL to its path ("https://github.com/fmtlib/fmt.git" is "fmtlib/fmt").
func repoPath(url string) string {
	url = strings.TrimSuffix(strings.TrimSuffix(url, "/"), ".git")
	if _, rest, ok := strings.Cut(url, "://"); ok {
		if _, p, ok := strings.Cut(rest, "/"); ok {
			return p
		}
	} else if _, p, ok := strings.Cut(url, ":"); ok {
		return p
	}
	return url
}

func findings(w io.Writer, list []upload.Finding) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  PACKAGE\tINSTALLED\tUPGRADE TO\tADVISORY\tLOCKFILE")
	for _, f := range list {
		target := "-"
		if f.UpgradeTarget != nil {
			target = *f.UpgradeTarget
			if f.ReleaseUnchecked {
				target += " (release status not checked)"
			}
		} else if f.FixedVersion != nil || len(f.FixedVersions) > 0 {
			// A submodule between tags: the fixes on its branch, else every branch's, none picked.
			fixes := []string{}
			if f.FixedVersion != nil {
				fixes = append(fixes, short(*f.FixedVersion))
			}
			for _, fix := range f.FixedVersions {
				fixes = append(fixes, short(fix))
			}
			target = strings.Join(fixes, " / ")
			switch {
			case f.FixBranch == "other":
				target = "none on its branch (other branches: " + target + ")"
			case f.FixBranch == "unknown" && len(fixes) == 1:
				target += " (branch not confirmed)"
			}
		} else if f.ReleaseUnchecked {
			// GitHub failing and no release list stored: the server recommends no tag picked by its name alone.
			target = "none (release status not checked)"
		}
		installed := short(f.InstalledVersion)
		if f.InstalledTag != nil {
			installed = *f.InstalledTag // a submodule on a release tag: the tag says more than its commit
		}
		if f.Floating {
			installed = "version not determined (" + tracks(f.InstalledVersion) + ")"
		}
		if f.Estimated != "" {
			installed += " (estimated)" // read from a prebuilt library's strings and symbols
		}
		pkg := f.Package
		if f.MirrorOf != "" {
			// Matched through an upstream: a private mirror pinned to its commit, or a fork.
			how := "fork"
			if f.MirrorEvidence == "commit" {
				how = "mirror"
			}
			pkg += " (" + how + " of " + repoPath(f.MirrorOf) + ")"
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", Clean(pkg), Clean(installed), Clean(target), Clean(f.AdvisoryID), Clean(f.LockfilePath))
	}
	_ = tw.Flush()
}

// Clean replaces control characters (escape sequences, carriage returns, line breaks, tabs), bidirectional overrides
// and invalid UTF-8 with "?". Every string from the server's answer or the scanned tree (lockfile paths, package
// names) goes through it before it is printed: as it is, it could rewrite the terminal or start a CI log command
// ("::warning::" on a line of its own). A text that could start a line as a CI command ("::error::" for GitHub
// Actions) gets its first character replaced too: a path or a project name often does; "##" ("##vso[" for Azure
// Pipelines, "##[" for GitHub's older form) works anywhere in a line, so it is replaced everywhere. Credentials in URLs
// are dropped.
func Clean(s string) string { return escape(redact.Text(s)) }

func escape(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return '?'
		}
		return r
	}, s)
	if strings.HasPrefix(strings.TrimSpace(s), "::") {
		s = strings.Replace(s, ":", "?", 1)
	}
	for strings.Contains(s, "##") {
		s = strings.ReplaceAll(s, "##", "?#")
	}
	return s
}

// JSON writes the same characters of a JSON text as \u escapes: the values stay what they are.
func JSON(s string) string {
	var b strings.Builder
	runes := []rune(s)
	for i, r := range runes {
		hash := r == '#' && i+1 < len(runes) && runes[i+1] == '#'
		if hash || r != '\n' && r != '\t' && r != '\r' && unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			fmt.Fprintf(&b, `\u%04x`, r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// tracks names what a pin to a branch or HEAD follows, like the dashboard: "tracks branch main", "tracks HEAD".
func tracks(version string) string {
	if version == "HEAD" {
		return "tracks HEAD"
	}
	return "tracks branch " + strings.TrimPrefix(version, "refs/heads/")
}

var commitSHA = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

// short abbreviates a commit SHA (git submodules) to 7 characters, like git and the dashboard.
func short(version string) string {
	if commitSHA.MatchString(version) {
		return version[:7]
	}
	return version
}
