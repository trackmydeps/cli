package cli

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/trackmydeps/cli/internal/binlib"
	"github.com/trackmydeps/cli/internal/discover"
)

const zlibModule = "[submodule \"z\"]\n\tpath = z\n\turl = https://github.com/madler/zlib\n"

// A vendored library brings its .gitmodules without its .git: not checked and said so, but nothing the project can
// repair. The scanned directory's own one, or a checkout that is there and can't be read, fails the run.
func TestGitmodulesWithoutACheckout(t *testing.T) {
	for _, c := range []struct {
		name, file, git string
		code            int
		reason          string
	}{
		{"nested", "third_party/lib/.gitmodules", "", ExitOK, "submodule-no-checkout"},
		{"in the root", ".gitmodules", "", ExitUsage, "file-rejected"},
		{"nested, with a checkout without an index", "third_party/lib/.gitmodules", "third_party/lib/.git/HEAD", ExitUsage, "file-rejected"},
	} {
		t.Run(c.name, func(t *testing.T) {
			url, body := echoing(t)
			root := project(t)
			writeFile(t, root, c.file, zlibModule)
			if c.git != "" {
				writeFile(t, root, c.git, "ref: refs/heads/main\n")
			}
			code, stdout, stderr := run(t, []string{"scan", root}, url)
			if code != c.code || !strings.Contains(*body, `"uncheckedReason":"`+c.reason+`"`) {
				t.Fatalf("exit %d, want %d\n%s%s\n%s", code, c.code, stdout, stderr, *body)
			}
			if !strings.Contains(stdout, c.file) || !strings.Contains(stdout, "INCOMPLETE: 1 not checked") || strings.Contains(stdout, "Failing: ") != (code != ExitOK) {
				t.Errorf("the report:\n%s", stdout)
			}
		})
	}
}

// A sparse file, one byte over the limit: a whole archive with one member, so only its size is wrong.
func TestALibraryOverTheSizeLimitFailsTheRun(t *testing.T) {
	url, body := echoing(t)
	root := project(t)
	writeFile(t, root, "lib/libz.a", fmt.Sprintf("!<arch>\n%-48s%-10d`\n", "x.o/", binlib.MaxSize+1-68))
	if err := os.Truncate(filepath.Join(root, "lib/libz.a"), binlib.MaxSize+1); err != nil {
		t.Fatal(err)
	}
	unreadLibrary(t, root, url, body)
}

// elfObject is the first ELF file inside a fixture archive.
func elfObject(t *testing.T) []byte {
	t.Helper()
	archive, err := os.ReadFile("../binlib/testdata/synthetic/liblzo.a")
	if err != nil {
		t.Fatal(err)
	}
	for at := 8; at+60 <= len(archive); {
		size, err := strconv.Atoi(strings.TrimSpace(string(archive[at+48 : at+58])))
		if err != nil {
			t.Fatal(err)
		}
		if data := archive[at+60 : at+60+size]; strings.HasPrefix(string(data), elf.ELFMAG) {
			return slices.Clone(data)
		}
		at += 60 + size + size%2
	}
	t.Fatal("no ELF object in the archive")
	return nil
}

func TestADamagedELFFailsTheRun(t *testing.T) {
	whole := elfObject(t)
	for name, content := range map[string][]byte{
		"cut in half":     whole[:len(whole)/2],
		"only its header": whole[:20],
	} {
		t.Run(name, func(t *testing.T) {
			url, body := echoing(t)
			root := project(t)
			writeFile(t, root, "lib/libz.a", string(content))
			unreadLibrary(t, root, url, body)
		})
	}
}

// A symbol that names a section the file doesn't have used to stop the whole scan.
func TestAnELFSymbolOfAMissingSectionStopsNothing(t *testing.T) {
	content := elfObject(t)
	f, err := elf.NewFile(strings.NewReader(string(content)))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range f.Sections {
		if s.Type == elf.SHT_DYNSYM || s.Type == elf.SHT_SYMTAB {
			for at := s.Offset; at < s.Offset+s.Size; at += elf.Sym64Size {
				if binary.LittleEndian.Uint16(content[at+6:]) != 0 {
					binary.LittleEndian.PutUint16(content[at+6:], 0xfe00)
				}
			}
		}
	}
	url, body := echoing(t)
	root := project(t)
	writeFile(t, root, "lib/libz.so.1", string(content))
	code, stdout, stderr := run(t, []string{"scan", root}, url)
	if code != ExitOK || strings.Contains(*body, "binary-unreadable") || !strings.Contains(*body, `"lodash"`) || !strings.Contains(*body, `"lib#Native"`) {
		t.Errorf("exit %d\n%s%s\n%s", code, stdout, stderr, *body)
	}
}

func unreadLibrary(t *testing.T, root, url string, body *string) {
	t.Helper()
	code, stdout, stderr := run(t, []string{"scan", root}, url)
	if code != ExitUsage || !strings.Contains(*body, `"name":"libz.a"`) || !strings.Contains(*body, `"uncheckedReason":"binary-unreadable"`) || !strings.Contains(*body, `"lodash"`) {
		t.Errorf("exit %d, want %d\n%s%s\n%s", code, ExitUsage, stdout, stderr, *body)
	}
	if !strings.Contains(stdout, "libz.a") || !strings.Contains(stdout, "INCOMPLETE") || !strings.Contains(stdout, "Failing: ") {
		t.Errorf("the report:\n%s", stdout)
	}
}

func TestMoreLibrariesThanAScanReadsFailTheRun(t *testing.T) {
	url, body := echoing(t)
	root := project(t)
	for i := range discover.MaxBinaries {
		writeFile(t, root, fmt.Sprintf("lib/lib%04d.a", i), "!<arch>\n")
	}
	if code, stdout, stderr := run(t, []string{"scan", root}, url); code != ExitOK || strings.Contains(*body, "binaries-capped") {
		t.Fatalf("at the limit: exit %d\n%s%s", code, stdout, stderr)
	}
	writeFile(t, root, "lib/one-more.a", "!<arch>\n")
	code, stdout, stderr := run(t, []string{"scan", root}, url)
	if code != ExitUsage || !strings.Contains(*body, `"uncheckedReason":"binaries-capped"`) || !strings.Contains(stdout, "INCOMPLETE") || !strings.Contains(stdout, "2,000 prebuilt libraries") {
		t.Errorf("past it: exit %d, want %d\n%s%s", code, ExitUsage, stdout, stderr)
	}
}

// Nothing of these is sent, so the note is the only sign of them.
func TestManifestsThatAreNoTargetGetANote(t *testing.T) {
	url, body := echoing(t)
	root := project(t)
	writeFile(t, root, "tools/go.mod", "module example.com/tools\n")
	writeFile(t, root, "cmake/real.txt", "project(x)\n")
	if err := os.Symlink("real.txt", filepath.Join(root, "cmake/CMakeLists.txt")); err != nil {
		t.Skip(err)
	}
	code, stdout, stderr := run(t, []string{"scan", root}, url)
	if code != ExitOK || strings.Contains(*body, "tools/go.mod") || strings.Contains(*body, "CMakeLists") {
		t.Errorf("exit %d\n%s\n%s", code, stdout, *body)
	}
	for _, note := range []string{"tools/go.mod: no go.sum beside it, so it is not checked", "cmake/CMakeLists.txt: a symbolic link, not followed"} {
		if !strings.Contains(stderr, note) {
			t.Errorf("no note %q in:\n%s", note, stderr)
		}
	}
}
