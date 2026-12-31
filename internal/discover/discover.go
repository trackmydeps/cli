// Package discover finds the lockfiles under a directory.
package discover

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/trackmydeps/cli/internal/conan"
	"github.com/trackmydeps/cli/internal/meson"
	"github.com/trackmydeps/cli/internal/vcpkg"
	"github.com/trackmydeps/cli/pkg/lockfile"
)

// Lockfile is one lockfile found, with its sibling manifest when there is one.
type Lockfile struct {
	Path     string // relative to the scanned root, forward slashes
	Content  []byte
	Manifest []byte            // nil without a manifest
	Includes map[string][]byte // requirements files: the "-r" files that aren't scanned on their own (Content and these as requirements() leaves them)
	// CMakeFiles: a CMake project (Path is its topmost CMakeLists.txt): every CMakeLists.txt and *.cmake in its
	// folder and below, keyed by path relative to that folder (the declaring file sent with each dependency).
	CMakeFiles map[string][]byte
	// WrapFiles: a Meson project (Path is its topmost meson.build): every subprojects/*.wrap in its folder and below,
	// keyed by path relative to that folder (the wrap sent with each subproject).
	WrapFiles map[string][]byte
	// Outside: the manifest or "-r" includes that are links out of the scanned root (relative to it): not read.
	Outside []string
	// Unchecked: entries of a requirements file that are sent as not checked, by file and line.
	Unchecked []Unchecked
	// Skipped: why this file isn't a target, for a note to the user; nothing of it is sent.
	Skipped string
	// Rejected: why the target wasn't read (a file it reads, or all of them together, past its budget); sent as not
	// checked, never as clean.
	Rejected string
	load     func(*os.Root) (Lockfile, error) // set by Targets: reads the files above
}

// Load reads a target from Targets: its files, within its budget, or Rejected when they are past it.
func (l Lockfile) Load(root string) (Lockfile, error) {
	if l.load == nil {
		return l, nil
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return Lockfile{}, err
	}
	defer func() { _ = r.Close() }()
	return l.load(r)
}

// What one target reads at most, its manifest, includes, CMake files or wraps together (the web's
// ScanRunner::MAX_FILE_BYTES, the engine's largest scan request, and PARSED_MAX_BYTES for the files the web parses
// itself: Conan, vcpkg, .gitmodules, Meson): an 87 MB pnpm-lock.yaml took 458 MB to parse, 60 .cmake files of 10 MB
// each 1.2 GB to hold.
const (
	MaxFileBytes   = 10 << 20
	ParsedMaxBytes = 1 << 20
)

// TooLarge is a target past its budget, worded like the web's FileTooLarge.
type TooLarge struct {
	Path  string // the file, or the target when its files add up past the budget (Total)
	Max   int
	Total bool
}

func (e *TooLarge) Error() string {
	if e.Total {
		return fmt.Sprintf("%s and the files it reads add up to more than %d MB, the most the scanner reads.", e.Path, e.Max>>20)
	}
	return fmt.Sprintf("%s is larger than %d MB, the most the scanner reads.", e.Path, e.Max>>20)
}

// budget is one target's: every file it reads counts against max, and no file is read past max+1 bytes.
type budget struct {
	target    string
	max, used int
}

// read reads the regular file rel (relative to the root, forward slashes) through the root within the budget,
// *TooLarge past it. The root refuses a symlink out of it, also one swapped in after the walk saw a regular file.
func (b *budget) read(root *os.Root, rel string) ([]byte, error) {
	f, err := open(root, rel)
	if err != nil {
		return nil, err
	}
	content, err := io.ReadAll(io.LimitReader(f, int64(b.max)+1))
	_ = f.Close() // read only: nothing to lose on close
	if err != nil {
		return nil, err
	}
	if len(content) > b.max {
		return nil, &TooLarge{Path: rel, Max: b.max}
	}
	if b.used += len(content); b.used > b.max {
		return nil, &TooLarge{Path: b.target, Max: b.max, Total: true}
	}
	return content, nil
}

// rejected turns a target that can't be read (past its budget, no permission, not a regular file) into a Lockfile sent
// as not checked: one file never stops the scan of the others.
func rejected(rel string, err error) (Lockfile, error) {
	return Lockfile{Path: rel, Rejected: err.Error()}, nil
}

// Gitmodules is the file that declares git submodules: not a lockfile the engine parses, read by package submodule.
const Gitmodules = ".gitmodules"

// IsGitmodules reports whether this is a .gitmodules file rather than a lockfile.
func (l Lockfile) IsGitmodules() bool {
	return path.Base(l.Path) == Gitmodules
}

// CMakeLists is the topmost file of a CMake project: its dependencies are read by package cmake.
const CMakeLists = "CMakeLists.txt"

// IsCMake reports whether this is a CMake project rather than a lockfile.
func (l Lockfile) IsCMake() bool {
	return l.CMakeFiles != nil
}

// MesonBuild is the topmost file of a Meson project: its subprojects' wraps are read by package meson.
const MesonBuild = "meson.build"

// IsMeson reports whether this is a Meson project rather than a lockfile.
func (l Lockfile) IsMeson() bool {
	return l.WrapFiles != nil
}

// IsConan reports whether this is a Conan file (conan.lock, conanfile.py, conanfile.txt), read by package conan.
func (l Lockfile) IsConan() bool {
	return conan.IsFile(path.Base(l.Path))
}

// IsVcpkg reports whether this is a vcpkg.json (Manifest: its vcpkg-configuration.json), read by package vcpkg.
func (l Lockfile) IsVcpkg() bool {
	return path.Base(l.Path) == vcpkg.Manifest
}

// Name is the lockfile's name for the engine ("package-lock.json", "requirements/dev.txt").
func (l Lockfile) Name() string {
	name, _ := lockfile.Filename(l.Path)
	return name
}

// Dependency, build and environment folders: what they hold isn't the project's own lockfile.
var skippedDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true, "__pycache__": true,
	".tox": true, "site-packages": true, "target": true, "bin": true, "obj": true, "build": true, ".gradle": true,
	"_deps":           true, // CMake's FetchContent downloads (cmake-build-* too)
	"vcpkg_installed": true, // vcpkg's installed packages
}

// skippedDir reports whether a folder of this name isn't walked.
func skippedDir(name string) bool {
	return skippedDirs[name] || strings.HasPrefix(name, "cmake-build-")
}

// Targets walks root and returns its lockfiles sorted by path, each still to Load: one target's files are held at a
// time, not every target's (60 CMake projects of 10 MB each, or 40 Cargo.lock files, ran out of 512 MB). Like Find, skipping dependency and build folders (skippedDirs)
// and the ignored paths (relative prefixes like "examples" or "tests/fixtures"). go.mod counts only beside go.sum
// (a tidied module), else it is returned as Skipped. .gitmodules files are returned too (IsGitmodules), each topmost CMakeLists.txt with the
// CMake files below it (IsCMake) and each topmost meson.build with the wraps below it, when there is one (IsMeson).
func Targets(root string, ignore []string) ([]Lockfile, error) {
	var found []Lockfile
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	cmakeFiles := map[string]bool{} // read per project below, in its budget
	mesonFiles := map[string]bool{}
	var links []string // lockfiles that are symbolic links (or pipes, sockets): never followed
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel != "." && Ignored(rel, ignore) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if rel != "." && skippedDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if (d.Name() == CMakeLists || strings.HasSuffix(d.Name(), ".cmake")) && d.Type().IsRegular() {
			cmakeFiles[rel] = true
			return nil
		}
		if d.Name() == CMakeLists { // ROS workspaces link theirs to the toolchain's: no reason to fail
			found = append(found, Lockfile{Path: rel, Skipped: "a symbolic link, not followed: its dependencies are not checked."})
			return nil
		}
		if (d.Name() == MesonBuild || meson.IsWrap(rel)) && d.Type().IsRegular() {
			mesonFiles[rel] = true
			return nil
		}
		if name, ok := lockfile.Filename(rel); !d.Type().IsRegular() && (ok && name != "go.mod" || d.Name() == Gitmodules || conan.IsFile(d.Name()) || d.Name() == vcpkg.Manifest) {
			links = append(links, rel)
			return nil
		}
		if (conan.IsFile(d.Name()) || d.Name() == vcpkg.Manifest) && d.Type().IsRegular() {
			// A vcpkg port's own manifest (overlay ports, a vcpkg checkout) sits beside its portfile.cmake.
			if _, err := r.Lstat(filepath.FromSlash(beside(rel, "portfile.cmake"))); d.Name() == vcpkg.Manifest && err == nil {
				return nil
			}
			isVcpkg := d.Name() == vcpkg.Manifest
			found = append(found, Lockfile{Path: rel, load: func(r *os.Root) (Lockfile, error) {
				l := Lockfile{Path: rel}
				b := &budget{target: rel, max: ParsedMaxBytes}
				var err error
				if l.Content, err = b.read(r, rel); err != nil {
					return rejected(rel, err)
				}
				if isVcpkg {
					if l.Manifest, err = l.optional(r, beside(rel, vcpkg.Configuration), b); err != nil {
						return rejected(rel, err)
					}
				}
				return l, nil
			}})
			return nil
		}
		name, ok := lockfile.Filename(rel)
		if d.Name() == Gitmodules {
			name, ok = Gitmodules, true
		}
		if !ok || !d.Type().IsRegular() {
			return nil
		}
		if name == "go.mod" {
			if _, err := r.Lstat(filepath.FromSlash(beside(rel, "go.sum"))); err != nil {
				found = append(found, Lockfile{Path: rel, Skipped: "no go.sum beside it, so it is not checked: run go mod tidy if the module has dependencies."})
				return nil
			}
		}
		found = append(found, Lockfile{Path: rel, load: func(r *os.Root) (Lockfile, error) {
			b := &budget{target: rel, max: MaxFileBytes}
			if name == Gitmodules {
				b.max = ParsedMaxBytes
			}
			l := Lockfile{Path: rel}
			content, err := b.read(r, rel)
			if err != nil {
				return rejected(rel, err)
			}
			l.Content = content
			if bytes.IndexByte(content, 0) >= 0 {
				return Lockfile{Path: rel, Rejected: "it isn't UTF-8 text (PowerShell's > writes UTF-16: use Out-File -Encoding utf8)."}, nil
			}
			if manifestName := lockfile.Files[name]; manifestName != "" {
				if l.Manifest, err = l.optional(r, beside(rel, manifestName), b); err != nil {
					return rejected(rel, err)
				}
			}
			if lockfile.IsRequirements(name) {
				if err = l.readRequirements(r, content, ignore, b); err != nil {
					return rejected(rel, err)
				}
			}
			return l, nil
		}})
		return nil
	})
	if err != nil {
		return nil, err
	}
	for rel, files := range projects(cmakeFiles, CMakeLists, func(string) bool { return true }) {
		found = append(found, Lockfile{Path: rel, load: func(r *os.Root) (Lockfile, error) {
			read, err := readProject(r, rel, files, MaxFileBytes)
			if err != nil {
				return rejected(rel, err)
			}
			return Lockfile{Path: rel, Content: read[CMakeLists], CMakeFiles: read}, nil
		}})
	}
	for rel, wraps := range projects(mesonFiles, MesonBuild, meson.IsWrap) {
		if len(wraps) == 0 { // a meson.build without wraps names no dependency
			continue
		}
		// Only the wraps are read and budgeted, like the web: meson.build itself names no dependency.
		found = append(found, Lockfile{Path: rel, load: func(r *os.Root) (Lockfile, error) {
			read, err := readProject(r, rel, wraps, ParsedMaxBytes)
			if err != nil {
				return rejected(rel, err)
			}
			return Lockfile{Path: rel, WrapFiles: read}, nil
		}})
	}
	found = oneConanFilePerFolder(found)
	paths := map[string]bool{}
	for _, l := range found {
		paths[l.Path] = true
	}
	for _, rel := range links {
		// A link to a lockfile of the tree that is scanned where it lies hides nothing.
		if real, err := within(root, filepath.FromSlash(rel)); err == nil && paths[filepath.ToSlash(real)] {
			continue
		}
		found = append(found, Lockfile{Path: rel, Rejected: "it is a symbolic link or not a regular file, which the CLI doesn't follow."})
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Path < found[j].Path })
	return found, nil
}

// readProject reads a CMake or Meson project's files (paths relative to the folder of rel, its topmost file) in path
// order, in one budget.
func readProject(root *os.Root, rel string, files []string, max int) (map[string][]byte, error) {
	b := &budget{target: rel, max: max}
	dir := path.Dir(rel)
	out := make(map[string][]byte, len(files))
	slices.Sort(files)
	for _, f := range files {
		full := path.Join(dir, f)
		content, err := b.read(root, full)
		if err != nil {
			return nil, err
		}
		out[f] = content
	}
	return out, nil
}

// oneConanFilePerFolder keeps one Conan file per folder: its lock if there is one (exact versions), else
// conanfile.py (Conan's choice over conanfile.txt). A test_package folder's conanfile.py tests the recipe above it.
func oneConanFilePerFolder(found []Lockfile) []Lockfile {
	present := map[string]bool{}
	for _, l := range found {
		present[l.Path] = true
	}
	kept := found[:0]
	for _, l := range found {
		if l.IsConan() {
			dir := path.Dir(l.Path)
			if base := path.Base(dir); base == "test_package" || base == "test_v1_package" {
				continue
			}
			if preferred := slices.IndexFunc(conan.Files, func(f string) bool { return present[path.Join(dir, f)] }); conan.Files[preferred] != path.Base(l.Path) {
				continue
			}
		}
		kept = append(kept, l)
	}
	return kept
}

// projects groups the files found under each topmost file named top (no folder above it has one): its path => the
// member files in its folder and below, as paths relative to that folder.
func projects(files map[string]bool, top string, member func(string) bool) map[string][]string {
	out := map[string][]string{}
	for rel := range files {
		if path.Base(rel) != top || above(path.Dir(rel), top, files) {
			continue
		}
		prefix := ""
		if dir := path.Dir(rel); dir != "." {
			prefix = dir + "/"
		}
		out[rel] = []string{}
		for other := range files {
			if strings.HasPrefix(other, prefix) && member(other) {
				out[rel] = append(out[rel], other[len(prefix):])
			}
		}
	}
	return out
}

// above reports whether a folder above dir holds a file named top.
func above(dir, top string, files map[string]bool) bool {
	for dir != "." {
		dir = path.Dir(dir)
		if files[path.Join(dir, top)] {
			return true
		}
	}
	return false
}

// errOutside: a path that resolves outside the scanned root (a symlink out of it).
var errOutside = errors.New("is a link out of the scanned directory")

// errNotRegular: a folder, a pipe or a device.
var errNotRegular = errors.New("is not a regular file")

// open opens the regular file rel (relative to the root, forward slashes) through the root, which refuses a symlink
// out of it, also one swapped in after the walk saw a regular file.
func open(root *os.Root, rel string) (*os.File, error) {
	name := filepath.FromSlash(rel)
	if info, err := root.Stat(name); err == nil && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s %w", rel, errNotRegular) // before opening it: a pipe would wait for a writer
	}
	f, err := root.Open(name)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		// The root refuses a link out of it, and any absolute link: one to a file inside is opened where it points.
		var real string
		if real, err = within(root.Name(), name); err == nil {
			f, err = root.Open(real)
		} else if errors.Is(err, errOutside) {
			err = fmt.Errorf("%s %w", rel, errOutside)
		}
	}
	if err != nil {
		return nil, err
	}
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%s %w", rel, errNotRegular)
	}
	return f, nil
}

// within follows the links of name, a path the root refused to open: where it points, relative to root, or errOutside
// when that is out of root.
func within(root, name string) (string, error) {
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(filepath.Join(root, name))
	if errors.Is(err, fs.ErrNotExist) {
		return "", errOutside // the root found a link out; followed, it points nowhere
	}
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(realRoot, real)
	if err != nil || !filepath.IsLocal(rel) {
		return "", errOutside
	}
	return rel, nil
}

// optional reads a file beside the lockfile that may be missing (nil, no error); a link out of
// the root is noted in Outside and not read.
func (l *Lockfile) optional(root *os.Root, rel string, b *budget) ([]byte, error) {
	content, err := b.read(root, rel)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case errors.Is(err, errNotRegular):
		return nil, nil // a manifest only tells dev and direct packages apart
	case errors.Is(err, errOutside):
		l.Outside = append(l.Outside, rel)
		return nil, nil
	}
	return content, err
}

// beside is the path of name in rel's folder.
func beside(rel, name string) string {
	return path.Join(path.Dir(rel), name)
}

// Ignored reports whether rel is one of the prefixes or inside one.
func Ignored(rel string, prefixes []string) bool {
	for _, prefix := range prefixes {
		prefix = strings.Trim(filepath.ToSlash(prefix), "/")
		prefix = strings.TrimPrefix(prefix, "./")
		if prefix != "" && (rel == prefix || strings.HasPrefix(rel, prefix+"/")) {
			return true
		}
	}
	return false
}
