package discover

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// Find is Targets with every target loaded.
func Find(root string, ignore []string) ([]Lockfile, error) {
	found, err := Targets(root, ignore)
	if err != nil {
		return nil, err
	}
	for i := range found {
		if found[i], err = found[i].Load(root); err != nil {
			return nil, err
		}
	}
	return found, nil
}

func TestFindSkipsDependencyDirsAndIgnoredPaths(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{
		"package-lock.json", "package.json",
		"web/composer.lock",
		"web/vendor/acme/lib/composer.lock",
		"node_modules/x/package-lock.json",
		".git/yarn.lock",
		"examples/demo/yarn.lock",
		"tests/fixtures/pnpm-lock.yaml",
		"tests/pnpm-lock.yaml",
		"mix.lock",
	} {
		write(t, root, f)
	}

	found, err := Find(root, []string{"examples", "./tests/fixtures/"})
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, l := range found {
		paths = append(paths, l.Path)
	}
	if want := []string{"package-lock.json", "tests/pnpm-lock.yaml", "web/composer.lock"}; !reflect.DeepEqual(paths, want) {
		t.Fatalf("got %v, want %v", paths, want)
	}
	if found[0].Manifest == nil || found[2].Manifest != nil {
		t.Fatal("the manifest is read only when it sits next to the lockfile")
	}
}

func TestIgnoredMatchesWholeSegments(t *testing.T) {
	if Ignored("examples-old/yarn.lock", []string{"examples"}) {
		t.Fatal("a prefix matches whole path segments only")
	}
}

func write(t *testing.T, root, name string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFindNewEcosystemsAndRequirementsIncludes(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{
		"go.mod", "go.sum", "tools/go.mod", // tools/ has no go.sum: not tidied, skipped
		"rust/Cargo.lock", "rust/Cargo.toml", "rust/target/release/Cargo.lock",
		"py/.venv/lib/requirements.txt",
		"dotnet/obj/packages.lock.json", "dotnet/packages.lock.json",
	} {
		write(t, root, f)
	}
	writeText(t, root, "py/requirements.txt", "-r missing.txt\n-r common.txt\n-r requirements/base.txt\n-r ../../outside.txt\nflask==1.0\n")
	writeText(t, root, "py/common.txt", "-r nested/more.txt\n-r common.txt\nJinja2==2.11.2\n")
	writeText(t, root, "py/nested/more.txt", "six==1.0\n")
	writeText(t, root, "py/requirements/base.txt", "Django==3.2\n")

	found, err := Find(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string]Lockfile{}
	var paths []string
	for _, l := range found {
		paths = append(paths, l.Path)
		byPath[l.Path] = l
	}
	want := []string{"dotnet/packages.lock.json", "go.mod", "py/requirements.txt", "py/requirements/base.txt", "rust/Cargo.lock", "tools/go.mod"}
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("got %v, want %v", paths, want)
	}
	if byPath["rust/Cargo.lock"].Manifest == nil || byPath["go.mod"].Manifest != nil {
		t.Fatal("Cargo.toml is read; go.mod has no manifest")
	}
	if name := byPath["py/requirements/base.txt"].Name(); name != "requirements/base.txt" {
		t.Fatalf("name %q", name)
	}
	var keys []string
	for k := range byPath["py/requirements.txt"].Includes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if want := []string{"common.txt", "nested/more.txt"}; !reflect.DeepEqual(keys, want) {
		t.Fatalf("includes %v, want %v (requirements/base.txt is scanned on its own; outside the root is skipped)", keys, want)
	}
}

func writeText(t *testing.T, root, name, content string) {
	t.Helper()
	write(t, root, name)
	if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestACMakeProjectIsItsTopmostCMakeListsWithTheFilesBelow(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{
		"CMakeLists.txt", "cmake/deps.cmake", "src/CMakeLists.txt", "tools/gen/CMakeLists.txt",
		"build/_deps/fmt-src/CMakeLists.txt", "cmake-build-debug/x.cmake", "third_party/_deps/y/z.cmake",
		"examples/CMakeLists.txt", "docs/CMakeLists.txt.in",
		"other/CMakeLists.txt", // a second project only if nothing above it has one: the root does
	} {
		write(t, root, f)
	}

	found, err := Find(root, []string{"examples"})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0].Path != "CMakeLists.txt" || !found[0].IsCMake() {
		t.Fatalf("got %+v, want the root CMakeLists.txt alone", found)
	}
	var files []string
	for f := range found[0].CMakeFiles {
		files = append(files, f)
	}
	sort.Strings(files)
	if want := []string{"CMakeLists.txt", "cmake/deps.cmake", "other/CMakeLists.txt", "src/CMakeLists.txt", "tools/gen/CMakeLists.txt"}; !reflect.DeepEqual(files, want) {
		t.Fatalf("got %v, want %v", files, want)
	}

	// Side by side, none at the root: two projects, each with its own files.
	root = t.TempDir()
	for _, f := range []string{"app/CMakeLists.txt", "app/sub/CMakeLists.txt", "lib/CMakeLists.txt", "application/x.cmake"} {
		write(t, root, f)
	}
	found, err = Find(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 2 || found[0].Path != "app/CMakeLists.txt" || found[1].Path != "lib/CMakeLists.txt" || len(found[0].CMakeFiles) != 2 || len(found[1].CMakeFiles) != 1 {
		t.Fatalf("got %+v", found)
	}
}

func TestAMesonProjectIsItsTopmostMesonBuildWithTheWrapsBelow(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{
		"meson.build", "subprojects/zlib.wrap", "subprojects/zlib/meson.build", "subprojects/zlib/subprojects/x.wrap",
		"lib/meson.build", "lib/subprojects/fmt.wrap", "subprojects/packagecache/zlib.tar.gz",
		"build/subprojects/y.wrap", "examples/subprojects/z.wrap", "subprojects/notes.txt", "wraps/a.wrap",
	} {
		write(t, root, f)
	}
	found, err := Find(root, []string{"examples"})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0].Path != "meson.build" || !found[0].IsMeson() || found[0].IsCMake() {
		t.Fatalf("got %+v, want the root meson.build alone", found)
	}
	var files []string
	for f := range found[0].WrapFiles {
		files = append(files, f)
	}
	sort.Strings(files)
	// The checkout's own wrap is read here and left out by package meson, which knows the checkout folders.
	if want := []string{"lib/subprojects/fmt.wrap", "subprojects/zlib.wrap", "subprojects/zlib/subprojects/x.wrap"}; !reflect.DeepEqual(files, want) {
		t.Fatalf("got %v, want %v", files, want)
	}

	// A meson.build without wraps names no dependency.
	root = t.TempDir()
	write(t, root, "meson.build")
	if found, err := Find(root, nil); err != nil || len(found) != 0 {
		t.Fatalf("got %+v, %v", found, err)
	}
}

// One Conan file per folder (the lock, else conanfile.py, else conanfile.txt), test_package recipes skipped; a
// vcpkg.json comes with its vcpkg-configuration.json.
func TestConanAndVcpkg(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{
		"conan.lock", "conanfile.py", "conanfile.txt", "app/conanfile.py", "app/conanfile.txt", "tools/conanfile.txt",
		"recipe/conanfile.py", "recipe/test_package/conanfile.py", "recipe/test_v1_package/conanfile.py",
		"build/conanfile.txt", "lib/conan.lock", "lib/conanfile.txt", "vcpkg.json", "vcpkg-configuration.json", "native/vcpkg.json",
		"ports/mylib/vcpkg.json", "ports/mylib/portfile.cmake", "vcpkg_installed/x64-linux/share/zlib/vcpkg.json",
	} {
		write(t, root, f)
	}
	found, err := Find(root, []string{"lib/conan.lock"})
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, l := range found {
		if !l.IsConan() && !l.IsVcpkg() {
			t.Errorf("%s: neither Conan nor vcpkg", l.Path)
		}
		paths = append(paths, l.Path)
		if l.IsVcpkg() && (l.Manifest != nil) != (l.Path == "vcpkg.json") {
			t.Errorf("%s: configuration %q", l.Path, l.Manifest)
		}
	}
	// An ignored lock leaves its folder's recipe to scan.
	if want := []string{"app/conanfile.py", "conan.lock", "lib/conanfile.txt", "native/vcpkg.json", "recipe/conanfile.py", "tools/conanfile.txt", "vcpkg.json"}; !reflect.DeepEqual(paths, want) {
		t.Fatalf("got %v, want %v", paths, want)
	}
}

// An install folder is skipped when a manifest in its folder or above reports its libraries with versions, else walked.
func TestInstallFoldersOfAManifestAreNotWalked(t *testing.T) {
	const (
		vcpkgManifest    = "vcpkg.json"
		withBaseline     = `{"dependencies": ["zlib"], "builtin-baseline": "3426db05b996481ca31e95fff3734cf23e0f51bc"}`
		noBaseline       = `{"dependencies": ["zlib"]}`
		overridden       = `{"dependencies": ["zlib"], "overrides": [{"name": "zlib", "version": "1.3.1"}]}`
		partlyOverridden = `{"dependencies": ["zlib", "fmt"], "overrides": [{"name": "zlib", "version": "1.3.1"}]}`
		configured       = `{"default-registry": {"kind": "git", "repository": "https://github.com/microsoft/vcpkg", "baseline": "3426db05b996481ca31e95fff3734cf23e0f51bc"}}`
		foreign          = `{"default-registry": {"kind": "git", "repository": "https://example.com/registry", "baseline": "3426db05b996481ca31e95fff3734cf23e0f51bc"}}`
	)
	dll, err := os.ReadFile("../binlib/testdata/pe/zlib1.dll")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		files  []string
		ignore []string
		want   []string
	}{
		{"beside vcpkg.json with a baseline", []string{"vcpkg.json", "vcpkg_installed/x64-windows/bin/zlib1.dll"}, nil, nil},
		{"under a nested folder", []string{"vcpkg.json", "app/vcpkg_installed/x64-windows/bin/zlib1.dll"}, nil, nil},
		{"baseline in vcpkg-configuration.json", []string{"vcpkg.json:" + noBaseline, "vcpkg-configuration.json:" + configured, "vcpkg_installed/x64-windows/bin/zlib1.dll"}, nil, nil},
		{"every dependency overridden", []string{"vcpkg.json:" + overridden, "vcpkg_installed/x64-windows/bin/zlib1.dll"}, nil, nil},
		{"no baseline", []string{"vcpkg.json:" + noBaseline, "vcpkg_installed/x64-windows/bin/zlib1.dll"}, nil, []string{"vcpkg_installed/x64-windows/bin/zlib1.dll"}},
		{"one dependency without a version", []string{"vcpkg.json:" + partlyOverridden, "vcpkg_installed/x64-windows/bin/zlib1.dll"}, nil, []string{"vcpkg_installed/x64-windows/bin/zlib1.dll"}},
		{"another registry", []string{"vcpkg.json:" + noBaseline, "vcpkg-configuration.json:" + foreign, "vcpkg_installed/x64-windows/bin/zlib1.dll"}, nil, []string{"vcpkg_installed/x64-windows/bin/zlib1.dll"}},
		{"no manifest", []string{"vcpkg_installed/x64-windows/bin/zlib1.dll"}, nil, []string{"vcpkg_installed/x64-windows/bin/zlib1.dll"}},
		{"manifest ignored", []string{"vcpkg.json", "vcpkg_installed/x64-windows/bin/zlib1.dll"}, []string{"vcpkg.json"}, []string{"vcpkg_installed/x64-windows/bin/zlib1.dll"}},
		{"a port's manifest", []string{"vcpkg.json", "portfile.cmake", "vcpkg_installed/x64-windows/bin/zlib1.dll"}, nil, []string{"vcpkg_installed/x64-windows/bin/zlib1.dll"}},
		{"manifest in a sibling", []string{"other/vcpkg.json", "app/vcpkg_installed/x64-windows/bin/zlib1.dll"}, nil, []string{"app/vcpkg_installed/x64-windows/bin/zlib1.dll"}},
		{"Conan full_deploy", []string{"conanfile.txt", "full_deploy/host/zlib/1.3.1/Release/x86_64/bin/zlib1.dll"}, nil, nil},
		{"full_deploy without a recipe", []string{"full_deploy/host/zlib/1.3.1/Release/x86_64/bin/zlib1.dll"}, nil, []string{"full_deploy/host/zlib/1.3.1/Release/x86_64/bin/zlib1.dll"}},
	} {
		root := t.TempDir()
		for _, f := range c.files {
			content := "{}"
			if name, text, ok := strings.Cut(f, ":"); ok {
				f, content = name, text
			} else if strings.HasSuffix(f, vcpkgManifest) {
				content = withBaseline
			}
			writeText(t, root, f, content)
			if strings.HasSuffix(f, ".dll") {
				if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(f)), dll, 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}
		files, _, _, err := Binaries(root, c.ignore)
		if err != nil || !reflect.DeepEqual(files, c.want) {
			t.Errorf("%s: got %v %v, want %v", c.name, files, err, c.want)
		}
	}
}

// TestUnknownExecutablesDontCount: executables whose version resource names no library are skipped before the limit,
// so a tree of tools still reports its DLL and isn't truncated; a known executable is kept.
func TestUnknownExecutablesDontCount(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile("../binlib/testdata/pe/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	root := t.TempDir()
	tool := read("tool.exe")
	if err := os.MkdirAll(filepath.Join(root, "tools"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= MaxBinaries; i++ {
		if err := os.WriteFile(filepath.Join(root, "tools", fmt.Sprintf("tool%04d.exe", i)), tool, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// vendor/ is walked after tools/: counted tools would push the DLL out.
	for name, content := range map[string][]byte{"vendor/zlib1.dll": read("zlib1.dll"), "vendor/openssl.exe": read("openssl.exe")} {
		if err := os.MkdirAll(filepath.Join(root, "vendor"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	files, _, truncated, err := Binaries(root, nil)
	if err != nil || truncated || !reflect.DeepEqual(files, []string{"vendor/openssl.exe", "vendor/zlib1.dll"}) {
		t.Fatalf("%v %v %v", files, truncated, err)
	}
}

// A link out of the scanned root (a file the CLI user can read, a secret) is never read: not as a "-r" include, a
// manifest beside a lockfile or a vcpkg configuration, also not through a linked folder.
func TestLinksOutOfTheRootAreNotRead(t *testing.T) {
	secrets := t.TempDir()
	writeText(t, secrets, "token", "ghp_secret\n")
	root := t.TempDir()
	writeText(t, root, "requirements.txt", "-r extra.txt\n-r linked/token\n-r missing.txt\n-r ../token\nrequests==2.31.0\n")
	writeText(t, root, "package-lock.json", "{}")
	writeText(t, root, "app/vcpkg.json", "{}")
	for link, target := range map[string]string{
		"extra.txt":                    filepath.Join(secrets, "token"),
		"linked":                       secrets,
		"package.json":                 filepath.Join(secrets, "token"),
		"app/vcpkg-configuration.json": filepath.Join(secrets, "token"),
	} {
		if err := os.Symlink(target, filepath.Join(root, filepath.FromSlash(link))); err != nil {
			t.Fatal(err)
		}
	}

	found, err := Find(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 3 {
		t.Fatalf("got %+v", found)
	}
	for _, l := range found {
		if l.Manifest != nil {
			t.Errorf("%s: read the manifest out of the root: %q", l.Path, l.Manifest)
		}
		if len(l.Includes) > 0 {
			t.Errorf("%s: read includes out of the root: %q", l.Path, l.Includes)
		}
	}
}

// A relative or absolute link to a file inside the root is read, and a go.sum that is a link still makes go.mod count.
func TestALinkInsideTheRootIsRead(t *testing.T) {
	root := t.TempDir()
	writeText(t, root, "requirements.txt", "-r linked.txt\n-r absolute.txt\n")
	writeText(t, root, "deps/base.txt", "flask==3.0.0\n")
	writeText(t, root, "deps/dev.txt", "pytest==8.0.0\n")
	writeText(t, root, "mod/go.mod", "module example.com/m\n")
	for link, target := range map[string]string{
		"linked.txt":   filepath.Join("deps", "base.txt"),
		"absolute.txt": filepath.Join(root, "deps", "dev.txt"),
		"mod/go.sum":   t.TempDir(),
	} {
		if err := os.Symlink(target, filepath.Join(root, filepath.FromSlash(link))); err != nil {
			t.Fatal(err)
		}
	}
	found, err := Find(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 2 || found[0].Path != "mod/go.mod" || string(found[1].Includes["linked.txt"]) != "flask==3.0.0\n" || string(found[1].Includes["absolute.txt"]) != "pytest==8.0.0\n" {
		t.Fatalf("got %+v", found)
	}
}

// A vcpkg.json that links out of the root is not read to decide whether vcpkg_installed is reported by it.
func TestAManifestLinkedFromOutsideDoesNotSkipItsInstallFolder(t *testing.T) {
	dll, err := os.ReadFile("../binlib/testdata/pe/zlib1.dll")
	if err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	writeText(t, outside, "vcpkg.json", `{"dependencies": ["zlib"], "builtin-baseline": "3426db05b996481ca31e95fff3734cf23e0f51bc"}`)
	root := t.TempDir()
	writeText(t, root, "vcpkg_installed/x64-windows/bin/zlib1.dll", string(dll))
	if err := os.Symlink(filepath.Join(outside, "vcpkg.json"), filepath.Join(root, "vcpkg.json")); err != nil {
		t.Fatal(err)
	}
	files, _, _, err := Binaries(root, nil)
	if err != nil || !reflect.DeepEqual(files, []string{"vcpkg_installed/x64-windows/bin/zlib1.dll"}) {
		t.Fatalf("got %v, %v", files, err)
	}
}

// Targets reads nothing: each target's files are read by its Load, so only one target's are held at a time.
func TestTargetsReadOneTargetAtATime(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{"a/Cargo.lock", "b/Cargo.lock", "c/CMakeLists.txt", "c/x.cmake"} {
		write(t, root, f)
	}
	found, err := Targets(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range found {
		if l.Content != nil || l.CMakeFiles != nil {
			t.Fatalf("%s read before Load", l.Path)
		}
	}
	l, err := found[2].Load(root)
	if err != nil || string(l.Content) != "{}" || len(l.CMakeFiles) != 2 {
		t.Fatalf("got %+v, %v", l, err)
	}
}
