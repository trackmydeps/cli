// Package cli is the cve-monitor command line.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/trackmydeps/cli/internal/binlib"
	"github.com/trackmydeps/cli/internal/cmake"
	"github.com/trackmydeps/cli/internal/conan"
	"github.com/trackmydeps/cli/internal/config"
	"github.com/trackmydeps/cli/internal/discover"
	"github.com/trackmydeps/cli/internal/gitinfo"
	"github.com/trackmydeps/cli/internal/meson"
	"github.com/trackmydeps/cli/internal/ospkg"
	"github.com/trackmydeps/cli/internal/report"
	"github.com/trackmydeps/cli/internal/submodule"
	"github.com/trackmydeps/cli/internal/upload"
	"github.com/trackmydeps/cli/internal/vcpkg"
	"github.com/trackmydeps/cli/pkg/lockfile"
)

// Exit codes, documented in the README.
const (
	ExitOK       = 0
	ExitFindings = 1 // findings at or above --fail-on
	ExitUsage    = 2 // usage or config error, or something couldn't be checked until it is changed
	ExitUpload   = 3 // no complete result: network or server error, a lookup that failed, output that couldn't be written
	ExitAuth     = 4 // the token was refused
)

// When several apply: 2 (running again won't help), then 3 (it may), then 1. So 0 and 1 always mean a complete check,
// and the findings are printed whatever the code is.

// Build is set from main via ldflags.
type Build struct{ Version, Commit, Date string }

// Env is everything the CLI touches outside its arguments, replaceable in tests.
type Env struct {
	Getenv func(string) string
	Stdout io.Writer
	Stderr io.Writer
	HTTP   *http.Client
	Sleep  func(time.Duration)
}

// writer remembers a failed write: a full disk or a closed pipe must not end as a success nobody saw.
type writer struct {
	io.Writer
	err error
}

func (w *writer) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if err != nil && w.err == nil {
		w.err = err
	}
	return n, err
}

// Run executes the command line and returns the exit code.
func Run(ctx context.Context, args []string, env Env, build Build) int {
	out := &writer{Writer: env.Stdout}
	env.Stdout = out
	code := command(ctx, args, env, build)
	if out.err != nil {
		fmt.Fprintf(env.Stderr, "Writing the output failed: %s\n", report.Clean(out.err.Error()))
		if code == ExitOK || code == ExitFindings {
			return ExitUpload
		}
	}
	return code
}

func command(ctx context.Context, args []string, env Env, build Build) int {
	usage := func() {
		fmt.Fprintf(env.Stderr, "trackmydeps CLI: reads lockfiles or OS packages locally and uploads only package names and versions.\nRun it once or in CI; nothing keeps running in the background.\n\nUsage:\n  cve-monitor scan [flags] [directory]\n  cve-monitor server [flags]\n  cve-monitor version\n\nRun \"cve-monitor scan -h\" or \"cve-monitor server -h\" for the flags.\n")
	}
	if len(args) == 0 {
		usage()
		return ExitUsage
	}
	switch args[0] {
	case "version", "--version", "-version":
		fmt.Fprintf(env.Stdout, "cve-monitor %s (commit %s, built %s)\n", build.Version, build.Commit, build.Date)
		return ExitOK
	case "scan":
		return scan(ctx, args[1:], env, build)
	case "server":
		return server(ctx, args[1:], env, build)
	case "help", "-h", "--help":
		usage()
		return ExitOK
	}
	fmt.Fprintf(env.Stderr, "Unknown command %q.\n", args[0])
	usage()
	return ExitUsage
}

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func scan(ctx context.Context, args []string, env Env, build Build) int {
	flags := flag.NewFlagSet("scan", flag.ContinueOnError)
	flags.SetOutput(env.Stderr)
	dryRun := flags.Bool("dry-run", false, "print the exact JSON that would be sent, send nothing")
	failOn := flags.String("fail-on", "", "exit 1 when a finding has this priority or a higher one: critical, high, medium, low or none (default none)")
	format := flags.String("format", "table", "output: table or json (the server's answer)")
	project := flags.String("project", "", "project name in trackmydeps (default: the git remote, else the directory name)")
	timeout := flags.Duration("timeout", upload.DefaultWait, "how long to wait for the scan's findings")
	var ignore stringList
	flags.Var(&ignore, "ignore", "path to leave out, relative to the directory (repeatable)")
	flags.Usage = func() {
		fmt.Fprintf(env.Stderr, "Usage: cve-monitor scan [flags] [directory]\n\nReads lockfiles locally and uploads only package names and versions.\nNeeds CVE_MONITOR_URL and CVE_MONITOR_TOKEN unless --dry-run.\n\nFlags:\n")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if flags.NArg() > 1 {
		fmt.Fprintln(env.Stderr, "Scan one directory at a time.")
		return ExitUsage
	}
	root := "."
	if flags.NArg() == 1 {
		root = flags.Arg(0)
	}
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		fmt.Fprintf(env.Stderr, "%s is not a directory.\n", root)
		return ExitUsage
	}

	file, err := config.Load(root)
	if err != nil {
		fmt.Fprintln(env.Stderr, report.Clean(err.Error()))
		return ExitUsage
	}
	if *failOn == "" {
		*failOn = file.FailOn
	}
	if *failOn == "" {
		*failOn = "none"
	}
	if code := checkOutput(*failOn, *format, env); code != ExitOK {
		return code
	}

	if file.Project != "" && *project == "" {
		fmt.Fprintf(env.Stderr, "Project name from %s: %s\n", config.FileName, report.Clean(file.Project))
	}
	if len(file.Ignore) > 0 {
		fmt.Fprintf(env.Stderr, "Not scanned, ignored by %s: %s\n", config.FileName, report.Clean(strings.Join(file.Ignore, ", ")))
	}
	payload, code := buildPayload(root, *project, append(file.Ignore, ignore...), file.Project, env)
	if code != ExitOK {
		return code
	}
	return deliver(ctx, payload, *dryRun, *failOn, *format, *timeout, env, build)
}

// server uploads the installed OS packages of a machine or a mounted root file system.
func server(ctx context.Context, args []string, env Env, build Build) int {
	flags := flag.NewFlagSet("server", flag.ContinueOnError)
	flags.SetOutput(env.Stderr)
	root := flags.String("root", "/", "root file system to read: / for this machine, or a mounted host or exported image")
	name := flags.String("name", "", "project name in trackmydeps (default: the root's /etc/hostname)")
	timeout := flags.Duration("timeout", upload.DefaultWait, "how long to wait for the check's findings")
	dryRun := flags.Bool("dry-run", false, "print the exact JSON that would be sent, send nothing")
	failOn := flags.String("fail-on", "none", "exit 1 when a finding has this priority or a higher one: critical, high, medium, low or none")
	format := flags.String("format", "table", "output: table or json (the server's answer)")
	flags.Usage = func() {
		fmt.Fprintf(env.Stderr, "Usage: cve-monitor server [flags]\n\nReads the installed OS packages (Debian, Ubuntu, Alpine) and uploads only package names and versions,\nthe host name and the kernel version. Runs once; it is not a daemon.\nNeeds CVE_MONITOR_URL and CVE_MONITOR_TOKEN unless --dry-run.\n\nFlags:\n")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(env.Stderr, "server takes no arguments; use --root to read another root file system.\n")
		return ExitUsage
	}
	if code := checkOutput(*failOn, *format, env); code != ExitOK {
		return code
	}

	inventory, err := ospkg.Read(*root)
	if err != nil {
		fmt.Fprintf(env.Stderr, "%s. Nothing was sent.\n", report.Clean(err.Error()))
		return ExitUsage
	}
	hostname, kernel := ospkg.Host(*root)
	if hostname == "" && filepath.Clean(*root) == "/" {
		hostname, _ = os.Hostname()
	}
	payload := upload.Payload{
		Project: upload.Project{Name: firstOf(*name, hostname)},
		Host:    &upload.Host{Kernel: optional(kernel)},
		Lockfiles: []upload.Lockfile{{
			Path:      inventory.Manager + "#" + inventory.Ecosystem,
			Ecosystem: inventory.Ecosystem,
			Packages:  make([]upload.Package, 0, len(inventory.Packages)),
		}},
	}
	if payload.Project.Name == "" {
		fmt.Fprintf(env.Stderr, "No host name found under %s (etc/hostname); pass --name.\n", *root)
		return ExitUsage
	}
	for _, p := range inventory.Packages {
		payload.Lockfiles[0].Packages = append(payload.Lockfiles[0].Packages, upload.Package{Name: p.Name, Version: p.Version, UncheckedReason: p.UncheckedReason, Binaries: p.Binaries})
	}
	return deliver(ctx, payload, *dryRun, *failOn, *format, *timeout, env, build)
}

func checkOutput(failOn, format string, env Env) int {
	if !config.ValidFailOn(failOn) {
		fmt.Fprintf(env.Stderr, "--fail-on must be critical, high, medium, low or none, not %q.\n", failOn)
		return ExitUsage
	}
	if format != "table" && format != "json" {
		fmt.Fprintf(env.Stderr, "--format must be table or json, not %q.\n", format)
		return ExitUsage
	}
	return ExitOK
}

// deliver prints the payload (--dry-run) or sends it, prints the answer and applies --fail-on.
func deliver(ctx context.Context, payload upload.Payload, dryRun bool, failOn, format string, timeout time.Duration, env Env, build Build) int {
	sanitize(&payload)
	if dryRun {
		out, _ := json.MarshalIndent(payload, "", "  ")
		fmt.Fprintln(env.Stdout, report.JSON(string(out)))
		return ExitOK
	}

	url, token := strings.TrimSpace(env.Getenv("CVE_MONITOR_URL")), strings.TrimSpace(env.Getenv("CVE_MONITOR_TOKEN"))
	if url == "" || token == "" {
		fmt.Fprintln(env.Stderr, "Set CVE_MONITOR_URL and CVE_MONITOR_TOKEN (or use --dry-run to see what would be sent).")
		return ExitUsage
	}
	if problem := checkURL(url); problem != "" {
		fmt.Fprintln(env.Stderr, problem)
		return ExitUsage
	}
	client := &upload.Client{URL: url, Token: token, UserAgent: "trackmydeps-cli/" + build.Version, HTTP: env.HTTP, Sleep: env.Sleep, Wait: timeout,
		Notify: func(s string) { fmt.Fprintln(env.Stderr, report.Clean(s)) }}
	result, raw, err := client.Send(ctx, payload)
	if err != nil {
		fmt.Fprintln(env.Stderr, report.Clean(err.Error()))
		var uploadErr *upload.Error
		if errors.As(err, &uploadErr) {
			switch uploadErr.Kind {
			case upload.Auth:
				return ExitAuth
			case upload.Rejected:
				return ExitUsage
			}
		}
		return ExitUpload
	}

	addUnread(&result, payload)
	reasons := env.Stdout
	if format == "json" {
		fmt.Fprintln(env.Stdout, report.JSON(strings.TrimSpace(string(raw))))
		reasons = env.Stderr // the answer alone on stdout
		if n := report.Incomplete(result); n > 0 {
			fmt.Fprintf(env.Stderr, "The check is INCOMPLETE: %d not checked, see \"unchecked\" and \"floating\" in the output.\n", n)
		}
	} else {
		report.Table(env.Stdout, result)
	}
	return verdict(reasons, result, failOn)
}

// addUnread adds what this CLI couldn't read to the server's list, should the server not have repeated it.
func addUnread(result *upload.Result, payload upload.Payload) {
	told := map[[2]string]bool{}
	for _, u := range result.Unchecked {
		told[[2]string{u.LockfilePath, u.Reason}] = true
	}
	for _, l := range payload.Lockfiles {
		for _, p := range l.Packages {
			if lasting(p.UncheckedReason) && !told[[2]string{l.Path, p.UncheckedReason}] {
				result.Unchecked = append(result.Unchecked, upload.Unchecked{LockfilePath: l.Path, Package: p.Name, Version: p.Version, Reason: p.UncheckedReason})
			}
		}
	}
}

// lasting: not checked, and running again changes nothing (a file that can't be read, a limit).
func lasting(reason string) bool {
	switch reason {
	case reasonRejected, discover.ReasonInclude, discover.ReasonUnreadable, binlib.Unreadable:
		return true
	}
	return strings.HasSuffix(reason, "-capped")
}

// passing: not checked because a lookup of the server failed this time.
func passing(reason string) bool {
	return reason == "commit-query-failed" || reason == "fork-lookup-failed" || reason == "ref-lookup-failed"
}

// verdict prints why the run fails, every reason of it, and returns the exit code. Reasons that are neither lasting nor
// passing (no exact version, a kernel no advisory data covers) don't fail it: the report says the check is incomplete.
func verdict(w io.Writer, result upload.Result, failOn string) int {
	rejected := 0
	var unread, failed []string
	for _, u := range result.Unchecked {
		name := u.Package
		if name == "" {
			name = u.LockfilePath
		}
		switch {
		case u.Reason == reasonRejected:
			rejected++
		case lasting(u.Reason):
			unread = append(unread, name)
		case passing(u.Reason):
			failed = append(failed, name)
		}
	}
	code := ExitOK
	if failOn != "none" {
		for _, f := range result.Findings {
			if !f.Ignored && !f.Informational && config.Rank(f.Priority) <= config.Rank(failOn) {
				fmt.Fprintf(w, "Failing: findings at %s or above.\n", failOn)
				code = ExitFindings
				break
			}
		}
	}
	if n := len(failed); n > 0 {
		fmt.Fprintf(w, "Failing: %d %s failed, so the check is incomplete; run it again later: %s\n", n, plural(n, "lookup", "lookups"), report.List(failed))
		code = ExitUpload
	}
	if n := len(unread); n > 0 {
		fmt.Fprintf(w, "Failing: %d %s could not be read or %s past a limit, so the check is incomplete: %s\n", n, plural(n, "entry", "entries"), plural(n, "is", "are"), report.List(unread))
		code = ExitUsage
	}
	if rejected > 0 {
		fmt.Fprintf(w, "Failing: %d %s could not be read, so nothing in %s was checked.\n", rejected, plural(rejected, "file", "files"), plural(rejected, "it", "them"))
		code = ExitUsage
	}
	return code
}

func buildPayload(root, flagProject string, ignore []string, fileProject string, env Env) (upload.Payload, int) {
	var payload upload.Payload
	found, err := discover.Targets(root, ignore)
	if err != nil {
		fmt.Fprintf(env.Stderr, "Reading %s failed: %s\n", root, report.Clean(err.Error()))
		return payload, ExitUsage
	}
	libraries, code := prebuilt(root, ignore, env)
	if code != ExitOK {
		return payload, code
	}
	if len(found) == 0 && len(libraries) == 0 {
		fmt.Fprintf(env.Stderr, "No lockfiles found in %s (see the README for the supported files).\n", root)
		return payload, ExitUsage
	}

	git := gitinfo.Read(root, env.Getenv)
	payload.Project.Name = firstOf(flagProject, fileProject, git.Remote)
	if payload.Project.Name == "" {
		abs, err := filepath.Abs(root)
		if err != nil {
			abs = root
		}
		payload.Project.Name = filepath.Base(abs)
		if genericNames[strings.ToLower(payload.Project.Name)] {
			fmt.Fprintf(env.Stderr, "No project name found: there is no git remote to read, and %q is where any repository could be mounted. Pass --project.\n", report.Clean(payload.Project.Name))
			return payload, ExitUsage
		}
	}
	payload.Project.Branch = optional(git.Branch)
	payload.Project.Commit = optional(git.Commit)

	payload.Lockfiles = []upload.Lockfile{}
	for _, l := range found {
		// One target's files at a time: read here, dropped once its packages are taken.
		if l.Skipped != "" {
			fmt.Fprintf(env.Stderr, "%s: %s\n", report.Clean(l.Path), l.Skipped)
			continue
		}
		var out upload.Lockfile
		if err := recovered(func() (err error) {
			loaded, err := l.Load(root)
			if err != nil {
				return err
			}
			l = loaded
			for _, o := range l.Outside {
				fmt.Fprintf(env.Stderr, "%s: %s is a link out of the scanned directory, not read.\n", report.Clean(l.Path), report.Clean(o))
			}
			if l.Rejected != "" {
				return errors.New(l.Rejected)
			}
			out, err = target(root, l)
			return err
		}); err != nil {
			// Sent as not checked, never left out: the web drops a target the upload omits, and its findings with it.
			fmt.Fprintf(env.Stderr, "%s: not checked: %s\n", report.Clean(l.Path), report.Clean(err.Error()))
			out = upload.Lockfile{Path: l.Path, Ecosystem: ecosystemOf(l.Path), Packages: []upload.Package{{Name: path.Base(l.Path), UncheckedReason: reasonRejected}}}
		}
		if len(out.Packages) > 0 || ecosystemOf(l.Path) != "GIT" || l.IsMeson() {
			payload.Lockfiles = append(payload.Lockfiles, out)
		}
	}
	payload.Lockfiles = append(payload.Lockfiles, libraries...)
	if len(payload.Lockfiles) == 0 {
		fmt.Fprintf(env.Stderr, "No lockfiles found in %s (see the README for the supported files).\n", root)
		return payload, ExitUsage
	}
	return payload, ExitOK
}

// target reads the packages of one loaded target.
func target(root string, l discover.Lockfile) (upload.Lockfile, error) {
	switch {
	case l.IsGitmodules():
		return submodules(root, l)
	case l.IsCMake():
		return cmakeDeps(root, l)
	case l.IsMeson():
		return mesonDeps(l), nil
	case l.IsConan():
		return conanDeps(l), nil
	case l.IsVcpkg():
		return vcpkgDeps(l), nil
	}
	packages, err := lockfile.Parse(l.Name(), l.Content, l.Manifest, l.Includes)
	if err != nil {
		return upload.Lockfile{}, err
	}
	if marker := complete[l.Name()]; len(packages) == 0 && marker != nil && !marker.Match(l.Content) {
		return upload.Lockfile{}, errors.New("it is empty or not a complete lockfile (a Git LFS pointer, a placeholder)")
	}
	out := upload.Lockfile{Path: l.Path, Ecosystem: lockfile.EcosystemOf(l.Name()), Packages: make([]upload.Package, 0, len(packages))}
	for _, p := range packages {
		out.Packages = append(out.Packages, upload.Package{Name: p.Name, Version: p.Version, IsDev: p.IsDev, IsDirect: p.IsDirect, Informational: p.Informational})
	}
	for _, u := range l.Unchecked {
		out.Packages = append(out.Packages, upload.Package{Name: u.Name, UncheckedReason: u.Reason})
	}
	// The modules an old go.mod leaves out: one entry, never checked, so the result never reads clean (the engine adds
	// it to a go.mod it reads itself; an upload reaches it as an inventory).
	if reason := lockfile.Incomplete(l.Name(), l.Content); reason != "" {
		out.Packages = append(out.Packages, upload.Package{Name: lockfile.GoModIncompletePackage, UncheckedReason: reason})
	}
	return out, nil
}

// prebuilt reads the prebuilt libraries under root (static archives, shared libraries, DLLs): one Native lockfile per
// folder, "<folder>#Native", with what each library's strings and symbols say about its version. Nothing of the
// binaries is sent but the library name, the version, the evidence and short labels of where it was read.
func prebuilt(root string, ignore []string, env Env) ([]upload.Lockfile, int) {
	files, headers, truncated, err := discover.Binaries(root, ignore)
	if err != nil {
		fmt.Fprintf(env.Stderr, "Reading %s failed: %s\n", root, report.Clean(err.Error()))
		return nil, ExitUsage
	}
	folders, err := binlib.Scan(root, files, headers)
	if err != nil {
		fmt.Fprintf(env.Stderr, "Reading a prebuilt library failed: %s\n", report.Clean(err.Error()))
		return nil, ExitUsage
	}
	out := make([]upload.Lockfile, 0, len(folders))
	direct := true
	for _, f := range folders {
		l := upload.Lockfile{Path: f.Dir + "#" + binlib.Ecosystem, Ecosystem: binlib.Ecosystem, Toolchains: f.Toolchains, Packages: make([]upload.Package, 0, len(f.Packages))}
		for _, p := range f.Packages {
			l.Packages = append(l.Packages, upload.Package{Name: p.Name, Version: p.Version, IsDirect: &direct, Path: p.Path, Evidence: p.Evidence, EvidenceSources: p.Sources, UncheckedReason: p.UncheckedReason})
		}
		out = append(out, l)
	}
	if truncated {
		left := upload.Package{Name: fmt.Sprintf("prebuilt libraries past the first %d", discover.MaxBinaries), UncheckedReason: "binaries-capped"}
		if i := slices.IndexFunc(out, func(l upload.Lockfile) bool { return l.Path == ".#"+binlib.Ecosystem }); i >= 0 {
			out[i].Packages = append(out[i].Packages, left)
		} else {
			out = append(out, upload.Lockfile{Path: ".#" + binlib.Ecosystem, Ecosystem: binlib.Ecosystem, Packages: []upload.Package{left}})
		}
	}
	return out, ExitOK
}

// cmakeDeps turns a CMake project into the GIT ecosystem's packages: each declared dependency's repository URL and
// the ref or commit it pins, as written (the server resolves refs). Relative URLs resolve against the origin remote.
func cmakeDeps(root string, l discover.Lockfile) (upload.Lockfile, error) {
	origin, _, _ := gitinfo.Checkout(root)
	files := make(map[string][]cmake.Command, len(l.CMakeFiles))
	for rel, content := range l.CMakeFiles {
		commands, err := cmake.Commands(content)
		if err != nil {
			return upload.Lockfile{}, err // not checked like a target past its byte budget, never clean
		}
		files[rel] = commands
	}
	out := upload.Lockfile{Path: l.Path, Ecosystem: "GIT", Packages: []upload.Package{}}
	direct := true
	for _, p := range cmake.Packages(files, origin) {
		out.Packages = append(out.Packages, upload.Package{Name: p.Name, Version: p.Version, IsDirect: &direct, Path: p.Path, Declaration: p.Declaration, UncheckedReason: p.UncheckedReason})
	}
	return out, nil
}

// mesonDeps turns a Meson project into the GIT ecosystem's packages: each [wrap-git]'s repository URL and its revision
// as written (head as HEAD; the server resolves refs). Other wraps are sent with an uncheckedReason.
func mesonDeps(l discover.Lockfile) upload.Lockfile {
	files := make(map[string]meson.Wrap, len(l.WrapFiles))
	for rel, content := range l.WrapFiles {
		files[rel] = meson.Read(content)
	}
	out := upload.Lockfile{Path: l.Path, Ecosystem: "GIT", Packages: []upload.Package{}}
	direct := true
	for _, p := range meson.Packages(files) {
		out.Packages = append(out.Packages, upload.Package{Name: p.Name, Version: p.Version, IsDirect: &direct, Path: p.Path, UncheckedReason: p.UncheckedReason})
	}
	return out
}

// conanDeps turns a Conan file into Native packages (C/C++ libraries the server matches through NVD's CPE data):
// a lock's exact references, else the recipe's requirements as written. Ranges and computed requirements are sent
// with an uncheckedReason.
func conanDeps(l discover.Lockfile) upload.Lockfile {
	out := upload.Lockfile{Path: l.Path, Ecosystem: binlib.Ecosystem, Packages: []upload.Package{}}
	for _, p := range conan.Packages(path.Base(l.Path), l.Content) {
		dev := p.IsDev
		out.Packages = append(out.Packages, upload.Package{Name: p.Name, Version: p.Version, IsDev: &dev, IsDirect: p.IsDirect, UncheckedReason: p.UncheckedReason})
	}
	return out
}

// vcpkgDeps turns a vcpkg.json into Native packages: an override's version, else the baseline commit (and a
// "version>=" minimum) the server resolves the version from.
func vcpkgDeps(l discover.Lockfile) upload.Lockfile {
	out := upload.Lockfile{Path: l.Path, Ecosystem: binlib.Ecosystem, Packages: []upload.Package{}}
	direct := true
	for _, p := range vcpkg.Packages(l.Content, l.Manifest) {
		dev := p.IsDev
		out.Packages = append(out.Packages, upload.Package{Name: p.Name, Version: p.Version, IsDev: &dev, IsDirect: &direct, Baseline: p.Baseline, UncheckedReason: p.UncheckedReason})
	}
	return out
}

// submodules turns a .gitmodules into the GIT ecosystem's packages: each declared submodule's URL and the commit
// the repository's index pins it to. Without a readable index there is no pinned commit: not checked.
func submodules(root string, l discover.Lockfile) (upload.Lockfile, error) {
	origin, index, ok := gitinfo.Checkout(filepath.Join(root, filepath.FromSlash(path.Dir(l.Path))))
	if !ok {
		// Vendored with a library, without its .git: nothing the project can repair, so it is listed and fails nothing.
		if dir := path.Dir(l.Path); dir != "." {
			if _, err := os.Lstat(filepath.Join(root, filepath.FromSlash(dir), ".git")); errors.Is(err, fs.ErrNotExist) {
				return upload.Lockfile{Path: l.Path, Ecosystem: "GIT", Packages: []upload.Package{{Name: path.Base(l.Path), UncheckedReason: reasonNoCheckout}}}, nil
			}
		}
		return upload.Lockfile{}, errors.New("there is no git checkout beside it, which names the submodules' commits")
	}
	gitlinks, err := submodule.Gitlinks(index)
	if err != nil {
		return upload.Lockfile{}, fmt.Errorf("reading the git index beside it failed: %w", err)
	}
	out := upload.Lockfile{Path: l.Path, Ecosystem: "GIT", Packages: []upload.Package{}}
	direct := true
	resolved := map[string]bool{}
	for _, s := range submodule.Parse(l.Content, origin) {
		resolved[s.Path] = true
		if sha, pinned := gitlinks[s.Path]; pinned {
			out.Packages = append(out.Packages, upload.Package{Name: s.URL, Version: sha, IsDirect: &direct, Path: s.Path})
		}
	}
	// A relative URL ("../lib.git") needs the origin remote: with any base, the ones left out above show.
	for _, s := range submodule.Parse(l.Content, "https://example.com/a/b/c/d/e/f/g/h") {
		if _, pinned := gitlinks[s.Path]; pinned && !resolved[s.Path] {
			out.Packages = append(out.Packages, upload.Package{Name: s.Path, IsDirect: &direct, Path: s.Path, UncheckedReason: reasonRelativeURL})
		}
	}
	return out, nil
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
