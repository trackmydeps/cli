package discover

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/trackmydeps/cli/internal/binlib"
	"github.com/trackmydeps/cli/internal/conan"
	"github.com/trackmydeps/cli/internal/vcpkg"
)

// Limits of the prebuilt library walk.
const (
	MaxBinaries   = 2000
	maxHeaderSize = 1 << 20
)

// binaryName: static archives, import and static .lib, shared libraries (libz.so.1.3), DLLs and executables, any
// case. An executable is kept only when its version resource names a library (binlib.KnownExecutable).
var binaryName = regexp.MustCompile(`(?i)\.(a|lib|dll|exe|so(\.\d+)*)$`)

// skippedBinaryDirs: what isn't the project's prebuilt libraries (its own build output, other ecosystems' packages),
// matched case-insensitively. vendor and bin are walked: prebuilt libraries live there.
var skippedBinaryDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, ".venv": true, "venv": true, "__pycache__": true,
	".tox": true, "site-packages": true, "target": true, "obj": true, "build": true, ".gradle": true, "_deps": true,
}

// Binaries walks the whole of root for prebuilt libraries: a library name (binaryName) whose first bytes are an ar
// archive, ELF or PE (or a Git LFS pointer to one), at most MaxBinaries of them (more: truncated). Executables whose version
// resource names no library are skipped before they count. It also returns the
// headers binlib reads versions from (binlib.HeaderFiles), by path.
func Binaries(root string, ignore []string) (files []string, headers map[string][]byte, truncated bool, err error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, nil, false, err
	}
	defer func() { _ = r.Close() }()
	headers = map[string][]byte{}
	headerFiles := binlib.HeaderFiles()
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
		lower := strings.ToLower(d.Name())
		if d.IsDir() {
			if rel != "." && (skippedBinaryDirs[lower] || strings.HasPrefix(lower, "cmake-build-") || reportedByManifest(r, rel, lower, ignore)) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if strings.HasSuffix(lower, ".h") {
			for _, h := range headerFiles {
				if strings.HasSuffix("/"+strings.ToLower(rel), "/"+h) {
					if info, err := d.Info(); err == nil && info.Size() <= maxHeaderSize {
						if headers[rel], err = (&budget{target: rel, max: maxHeaderSize}).read(r, rel); err != nil {
							return err
						}
					}
				}
			}
			return nil
		}
		if !binaryName.MatchString(d.Name()) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		f, err := r.Open(filepath.FromSlash(rel))
		if err != nil {
			return err
		}
		kind := binlib.Kind(f)
		if kind == "pe" && strings.HasSuffix(lower, ".exe") && !binlib.KnownExecutable(f) {
			kind = "" // a tool of the project: not read, not counted
		}
		// A Git LFS pointer stands for a library that wasn't checked out: listed, binlib reports it as unreadable.
		pointer := kind == "" && binlib.IsLFSPointer(f)
		_ = f.Close()
		if kind == "" && !pointer || info.Size() > binlib.MaxSize && strings.HasSuffix(lower, ".exe") {
			return nil
		}
		if len(files) == MaxBinaries {
			truncated = true
			return filepath.SkipAll
		}
		files = append(files, rel)
		return nil
	})
	return files, headers, truncated, err
}

// installFolders: package folders a package manager fills from a manifest the CLI reads (vcpkg's manifest mode;
// Conan's full_deploy and direct_deploy deployers), keyed by folder name => the manifests.
var installFolders = map[string][]string{
	"vcpkg_installed": {vcpkg.Manifest},
	"full_deploy":     conan.Files,
	"direct_deploy":   conan.Files,
}

// reportedByManifest: an install folder whose libraries a manifest in its folder or an ancestor already reports
// (the vcpkg.json beside vcpkg_installed/). A vcpkg.json counts only when every dependency resolves to a version
// (a baseline or an override): otherwise its lines are unchecked and the binaries carry the only versions, so the
// folder is walked like any other (a library may then show twice: unchecked from the manifest, checked from the DLL).
func reportedByManifest(root *os.Root, rel, lower string, ignore []string) bool {
	manifests, ok := installFolders[lower]
	if !ok {
		return false
	}
	for dir := path.Dir(rel); ; dir = path.Dir(dir) {
		for _, name := range manifests {
			m := path.Join(dir, name)
			info, err := root.Stat(filepath.FromSlash(m))
			if err != nil || !info.Mode().IsRegular() || Ignored(m, ignore) {
				continue
			}
			if name == vcpkg.Manifest && !vcpkgResolves(root, dir) {
				continue
			}
			return true
		}
		if dir == "." {
			return false
		}
	}
}

// vcpkgResolves: the folder's vcpkg.json is a project (not a port's own manifest beside its portfile.cmake) whose
// dependencies all get a version (none unchecked: no baseline, another registry, malformed).
func vcpkgResolves(root *os.Root, dir string) bool {
	if _, err := root.Lstat(filepath.FromSlash(path.Join(dir, "portfile.cmake"))); err == nil {
		return false
	}
	b := &budget{target: vcpkg.Manifest, max: ParsedMaxBytes}
	manifest, err := b.read(root, path.Join(dir, vcpkg.Manifest))
	if err != nil {
		return false
	}
	configuration, err := b.read(root, path.Join(dir, vcpkg.Configuration))
	if err != nil {
		configuration = nil
	}
	packages := vcpkg.Packages(manifest, configuration)
	for _, p := range packages {
		if p.UncheckedReason != "" {
			return false
		}
	}
	return len(packages) > 0
}
