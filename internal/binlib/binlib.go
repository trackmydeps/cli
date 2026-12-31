// Package binlib finds prebuilt C/C++ libraries (static archives, shared libraries, DLLs) and reads which library and
// version each holds from its strings and symbols, by the table in libraries.json. Only the result leaves the machine:
// the library name, the version, the evidence level and a few short labels saying where the version was read.
package binlib

import (
	"debug/elf"
	"debug/pe"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Ecosystem is what the server and the engine call these packages.
const Ecosystem = "Native"

// Reasons a library is listed without a version (uncheckedReason).
const (
	NoVersion = "binary-no-version"       // identified, but nothing in it (or a header beside it) names the version
	Conflict  = "binary-version-conflict" // its sources name different versions
	// Unreadable: too large, damaged or a Git LFS pointer. Its content is unknown, so the check fails.
	Unreadable = "binary-unreadable"
	Unknown    = "binary-unknown" // no library of the table: in-house or not supported yet, never "not clean"
)

// Evidence levels.
const (
	Strong = "strong" // two independent sources (kinds) agree
	Medium = "medium" // one specific source: a versioned string, a numeric version function, a header
	Weak   = "weak"   // only a bare version number: listed, never alerted
)

// MaxSources is how many evidence labels a package carries.
const MaxSources = 4

//go:embed libraries.json
var librariesJSON []byte

// Library is one entry of libraries.json. The engine reads the same file (name and cpes) to sync NVD's advisories.
type Library struct {
	Name string `json:"name"`
	// CPEs: NVD's vendor:product names of the library, all of them (LZO's advisories name lzo2 and liblzo2).
	CPEs []string `json:"cpes"`
	// Symbols identify the library: an object defining one of them is part of it.
	Symbols []string `json:"symbols"`
	// Unless: not reported from a file where one of these libraries is found (zlib-ng's zlib-compatible build
	// carries zlib's symbols and copyright strings with zlib's version).
	Unless  []string `json:"unless,omitempty"`
	Sources []Source `json:"sources"`
	Header  *Header  `json:"header,omitempty"`
	Note    string   `json:"note,omitempty"`
}

// Source is one place a version is read from.
type Source struct {
	// Kind: "string" and "buildinfo" (a versioned string anywhere in the file), "bare" (a bare number in the object
	// defining Symbol: weak on its own), "comment" (the .comment of the object defining Symbol), "function" (Symbol's
	// code is mov eax, imm32; ret on x86-64: the immediate), "data" (the constant at Symbol) or "versioninfo" (a DLL's
	// or executable's version resource whose ProductName or OriginalFilename Regex matches: its ProductVersion, else
	// FileVersion; read only when the file's own strings and code name no version).
	Kind  string `json:"kind"`
	Regex string `json:"regex,omitempty"` // capture group 1 is the version; versioninfo: matches the name
	// Fixed: versioninfo, read the resource's fixed numbers (a.b.c.d) when it has no version text, for a library that
	// puts its version there (Python puts a build number in the fourth part).
	Fixed  bool   `json:"fixed,omitempty"`
	Symbol string `json:"symbol,omitempty"`
	// Parts, Format: function and data, version part i is value / Parts[i][0] % Parts[i][1], printed with Format.
	Parts  [][2]uint64 `json:"parts,omitempty"`
	Format string      `json:"format,omitempty"`
	// Min: function and data, a smaller value is another layout (OpenSSL 1.x) and is not read.
	Min uint64 `json:"min,omitempty"`
	re  *regexp.Regexp
}

// Header is a header file whose macros give the version: their values joined with dots ("FREETYPE_MAJOR",
// "FREETYPE_MINOR", "FREETYPE_PATCH"), or one quoted version ("ZLIB_VERSION").
type Header struct {
	File   string   `json:"file"`
	Macros []string `json:"macros"`
}

// Libraries is the table.
var Libraries = load(librariesJSON)

func load(raw []byte) []*Library {
	var libs []*Library
	if err := json.Unmarshal(raw, &libs); err != nil {
		panic("libraries.json: " + err.Error())
	}
	for _, l := range libs {
		for i := range l.Sources {
			if l.Sources[i].Regex != "" {
				l.Sources[i].re = regexp.MustCompile(l.Sources[i].Regex)
			}
		}
	}
	return libs
}

// HeaderFiles are the header names the walk collects (lower case, matched as a path suffix).
func HeaderFiles() []string {
	var out []string
	for _, l := range Libraries {
		if l.Header != nil {
			out = append(out, strings.ToLower(l.Header.File))
		}
	}
	return out
}

// Package is one library found in a folder.
type Package struct {
	Name            string   `json:"name"`
	Version         string   `json:"version"`
	Path            string   `json:"path"`               // the library file, relative to the folder
	Evidence        string   `json:"evidence,omitempty"` // Strong, Medium or Weak; empty when unchecked
	Sources         []string `json:"sources,omitempty"`
	UncheckedReason string   `json:"uncheckedReason,omitempty"`
}

// Folder is a directory holding prebuilt libraries.
type Folder struct {
	Dir        string    `json:"dir"`                  // relative to the scanned root, "." for the root
	Toolchains []string  `json:"toolchains,omitempty"` // compilers named by the objects' .comment ("GCC 16.2.0"): metadata, not packages
	Packages   []Package `json:"packages"`
}

type candidate struct{ version, kind, label string }

// found is one library in one file.
type found struct {
	lib     *Library
	version string
	level   string
	sources []string
	reason  string
}

type fileResult struct {
	rel        string
	imports    bool // an import library: DLL function names, no code
	unreadable bool // too large, damaged or a Git LFS pointer: what it holds is unknown
	toolchains []string
	found      []found
}

// Scan reads the binaries (paths relative to root, forward slashes; never through a link out of root) and returns the
// folders holding them, sorted. headers are the header files found (HeaderFiles), by path.
func Scan(root string, files []string, headers map[string][]byte) ([]Folder, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	fromHeaders := headerVersions(headers)
	var results []fileResult
	for _, rel := range files {
		results = append(results, scanFile(r, rel, fromHeaders))
	}
	return folders(results), nil
}

// scanFile reads one file. A damaged or crafted one (debug/elf and debug/pe can panic on those) is unreadable and never
// stops the scan of the others.
func scanFile(root *os.Root, rel string, fromHeaders map[string]candidate) (result fileResult) {
	defer func() {
		if recover() != nil {
			result = fileResult{rel: rel, unreadable: true}
		}
	}()
	objects, imports, err := readFile(root, rel)
	return fileResult{rel: rel, imports: imports && err == nil, unreadable: err != nil, toolchains: toolchains(objects), found: identify(objects, fromHeaders)}
}

// MaxSize is the largest library that is read.
const MaxSize = 512 << 20

// IsLFSPointer reports whether a file is the text Git LFS leaves in place of a file it didn't fetch.
func IsLFSPointer(r io.ReaderAt) bool {
	head := make([]byte, len(lfsPointer))
	n, _ := r.ReadAt(head, 0)
	return string(head[:n]) == lfsPointer
}

const lfsPointer = "version https://git-lfs.github.com/spec/"

// wanted: the symbols whose bytes the table reads.
var wanted = func() map[string]bool {
	out := map[string]bool{}
	for _, l := range Libraries {
		for _, s := range l.Sources {
			if s.Kind == "function" || s.Kind == "data" {
				out[s.Symbol] = true
			}
		}
	}
	return out
}()

// readFile reads an archive's members, or a shared library as one object. imports: an import library (python.lib
// names python.dll's functions, no code).
func readFile(root *os.Root, rel string) (objects []object, imports bool, err error) {
	f, err := root.Open(filepath.FromSlash(rel))
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	kind := Kind(f)
	if st.Size() > MaxSize || kind == "" {
		return nil, false, errors.New("too large, or not a library")
	}
	if kind != "ar" {
		// Cut or damaged: its strings alone would pass it off as an unrecognized library.
		if kind == "elf" {
			_, err = elf.NewFile(f)
		} else {
			_, err = pe.NewFile(f)
		}
		if err != nil {
			return nil, false, err
		}
		return []object{readObject(path.Base(rel), f, st.Size(), wanted)}, false, nil
	}
	members, err := arMembers(f, st.Size()) // a damaged archive: what comes before the damage, and the error
	head := make([]byte, 6)
	importCount := 0
	for _, m := range members {
		r := io.NewSectionReader(f, m.off, m.size)
		if n, _ := r.ReadAt(head, 0); n == len(head) && isImportMember(head) {
			importCount++
			continue
		}
		objects = append(objects, readObject(m.name, r, m.size, wanted))
	}
	// An import library is import members plus a few COFF objects of its own (the import descriptor, the null thunk).
	return objects, importCount > 0 && importCount >= len(objects), err
}

// Kind returns "ar", "elf" or "pe" by the first bytes, "" for anything else.
func Kind(r io.ReaderAt) string {
	magic := make([]byte, len(arMagic))
	n, _ := r.ReadAt(magic, 0)
	switch {
	case n == len(arMagic) && string(magic) == arMagic:
		return "ar"
	case n >= 4 && string(magic[:4]) == "\x7fELF":
		return "elf"
	case n >= 2 && string(magic[:2]) == "MZ":
		return "pe"
	}
	return ""
}

var compilers = []*regexp.Regexp{
	regexp.MustCompile(`^GCC: \(.*\) (\d+\.\d+(?:\.\d+)?)`),
	regexp.MustCompile(`^(.*clang) version (\d+\.\d+(?:\.\d+)?)`),
}

// toolchains: "GCC 16.2.0", "Debian clang 19.1.7" (the build's vendor string and patch level dropped).
func toolchains(objects []object) []string {
	seen := map[string]bool{}
	for _, o := range objects {
		for _, c := range o.comments {
			if m := compilers[0].FindStringSubmatch(c); m != nil {
				seen["GCC "+m[1]] = true
			} else if m := compilers[1].FindStringSubmatch(c); m != nil {
				seen[strings.TrimSpace(m[1])+" "+m[2]] = true
			}
		}
	}
	return sortedKeys(seen)
}

// identify returns the libraries in one file with the version each one's sources agree on.
func identify(objects []object, fromHeaders map[string]candidate) []found {
	var out []found
	names := map[string]bool{}
	for _, l := range Libraries {
		cands, named := l.candidates(objects)
		if !named && !definesAny(objects, l.Symbols) {
			continue
		}
		if c, ok := fromHeaders[l.Name]; ok {
			cands = append(cands, c)
		}
		out = append(out, choose(l, cands))
		names[l.Name] = true
	}
	kept := out[:0]
	for _, f := range out {
		if !anyOf(names, f.lib.Unless) {
			kept = append(kept, f)
		}
	}
	return kept
}

// candidates reads every source; named: a versioned string (string, buildinfo) matched, which identifies the
// library without its symbols (a DLL keeps no symbol table).
func (l *Library) candidates(objects []object) (cands []candidate, named bool) {
	seen := map[[2]string]bool{}
	add := func(version, kind, label string) {
		if version == "" || seen[[2]string{version, kind}] {
			return
		}
		seen[[2]string{version, kind}] = true
		if len(label) > 120 {
			label = label[:120]
		}
		cands = append(cands, candidate{version, kind, label})
	}
	for _, s := range l.Sources {
		for _, o := range objects {
			switch s.Kind {
			case "versioninfo":
				if !s.namesResource(o.versionInfo) {
					continue
				}
				named = true
				if v, field, text := resourceVersion(o.versionInfo, s.Fixed); v != "" {
					add(v, s.Kind, fmt.Sprintf("%s: %s %q", o.name, field, text))
				}
			case "string", "buildinfo":
				for _, str := range o.strs {
					if m := s.re.FindStringSubmatch(str); m != nil {
						add(m[1], s.Kind, fmt.Sprintf("%s: %q", o.name, strings.TrimSpace(m[0])))
						named = true
					}
				}
			case "bare", "comment":
				if !o.defines[s.Symbol] {
					continue
				}
				strs := o.strs
				if s.Kind == "comment" {
					strs = o.comments
				}
				for _, str := range strs {
					if m := s.re.FindStringSubmatch(str); m != nil {
						add(m[1], s.Kind, fmt.Sprintf("%s: %q", o.name, strings.TrimSpace(m[0])))
					}
				}
			case "function", "data":
				b := o.at[s.Symbol]
				n, ok := movImm(b)
				if s.Kind == "data" {
					n, ok = constant(b)
				}
				if v, valid := s.decode(n); ok && valid {
					sep := " ="
					if s.Kind == "function" {
						sep = "() ="
					}
					add(v, s.Kind, fmt.Sprintf("%s%s %#x", s.Symbol, sep, n))
				}
			}
		}
	}
	return cands, named
}

// choose picks the version: the one every specific source names (several: a conflict), confirmed or not by a bare
// number; without a specific source, a single bare number (weak). Strong when two kinds agree. The version resource
// is specific only when nothing in the binary itself (a string, the code, the data) names a version: there it
// stands beside a header of the tree; a resource disagreeing with the binary is dropped.
func choose(l *Library, cands []candidate) found {
	specific := map[string]bool{}
	bare := map[string]bool{}
	resource := map[string]bool{}
	inBinary := false
	for _, c := range cands {
		switch c.kind {
		case "bare":
			bare[c.version] = true
		case "versioninfo":
			resource[c.version] = true
		default:
			specific[c.version] = true
			inBinary = inBinary || c.kind != "header"
		}
	}
	if !inBinary {
		for v := range resource {
			specific[v] = true
		}
	}
	pick := specific
	if len(specific) == 0 {
		pick = bare
	}
	labels := func(version string) (kinds map[string]bool, out []string) {
		kinds = map[string]bool{}
		var rest []string
		for _, c := range cands {
			if c.version != version {
				continue
			}
			if kinds[c.kind] {
				rest = append(rest, c.label)
			} else {
				out = append(out, c.label)
			}
			kinds[c.kind] = true
		}
		out = append(out, rest...)
		return kinds, out[:min(len(out), MaxSources)]
	}
	switch len(pick) {
	case 0:
		return found{lib: l, reason: NoVersion}
	case 1:
		version := sortedKeys(pick)[0]
		kinds, sources := labels(version)
		level := Medium
		switch {
		case len(kinds) >= 2:
			level = Strong
		case kinds["bare"]:
			level = Weak
		}
		return found{lib: l, version: version, level: level, sources: sources}
	}
	var sources []string
	for _, v := range sortedKeys(pick) {
		_, s := labels(v)
		sources = append(sources, s[0])
	}
	return found{lib: l, reason: Conflict, sources: sources[:min(len(sources), MaxSources)]}
}

// movImm reads a function that returns a constant on x86-64: mov eax, imm32 (B8 imm32) right before its return, the
// return being ret (C3), or pop rbp / leave / add rsp, imm8 then ret (unoptimized or stack-protected builds: liblzo.a's
// lzo_version checks a canary first). Anything else is no source.
func movImm(b []byte) (uint64, bool) {
	for i := 0; i+6 <= len(b); i++ {
		if b[i] != 0xb8 {
			continue
		}
		tail := b[i+5:]
		if len(tail) >= 1 && tail[0] == 0xc3 ||
			len(tail) >= 2 && (tail[0] == 0x5d || tail[0] == 0xc9) && tail[1] == 0xc3 ||
			len(tail) >= 5 && string(tail[:3]) == "\x48\x83\xc4" && tail[4] == 0xc3 {
			return uint64(binary.LittleEndian.Uint32(b[i+1 : i+5])), true
		}
	}
	return 0, false
}

// constant reads a little-endian 64-bit constant, or a 32-bit one when the symbol is that small.
func constant(b []byte) (uint64, bool) {
	switch {
	case len(b) >= 8:
		return binary.LittleEndian.Uint64(b), true
	case len(b) >= 4:
		return uint64(binary.LittleEndian.Uint32(b)), true
	}
	return 0, false
}

func (s Source) decode(n uint64) (string, bool) {
	if n == 0 || n < s.Min || len(s.Parts) == 0 {
		return "", false
	}
	parts := make([]any, len(s.Parts))
	for i, p := range s.Parts {
		if p[0] == 0 || p[1] == 0 {
			return "", false
		}
		parts[i] = n / p[0] % p[1]
	}
	return fmt.Sprintf(s.Format, parts...), true
}

var macro = regexp.MustCompile(`(?m)^[ \t]*#[ \t]*define[ \t]+(\w+)[ \t]+("?)(\d+(?:\.\d+)*[a-z]?)("?)[ \t]*(?:$|/[/*])`)

// headerVersions reads the version each library's header names; a library whose headers name different versions
// gets none (which one is beside the binary is unknown).
func headerVersions(headers map[string][]byte) map[string]candidate {
	out := map[string]candidate{}
	ambiguous := map[string]bool{}
	for _, rel := range sortedKeys(headers) {
		for _, l := range Libraries {
			if l.Header == nil || !hasPathSuffix(rel, l.Header.File) {
				continue
			}
			values := map[string]string{}
			for _, m := range macro.FindAllSubmatch(headers[rel], -1) {
				values[string(m[1])] = string(m[3])
			}
			var parts []string
			for _, name := range l.Header.Macros {
				if v, ok := values[name]; ok {
					parts = append(parts, v)
				}
			}
			if len(parts) != len(l.Header.Macros) {
				continue
			}
			version := strings.Join(parts, ".")
			if prev, ok := out[l.Name]; ok && prev.version != version {
				ambiguous[l.Name] = true
			}
			if _, ok := out[l.Name]; !ok {
				out[l.Name] = candidate{version, "header", fmt.Sprintf("%s: %s", rel, version)}
			}
		}
	}
	for name := range ambiguous {
		delete(out, name)
	}
	return out
}

// hasPathSuffix: rel ends with the path suffix (whole path components, case ignored).
func hasPathSuffix(rel, suffix string) bool {
	rel, suffix = strings.ToLower(rel), strings.ToLower(suffix)
	return rel == suffix || strings.HasSuffix(rel, "/"+suffix)
}

var rank = map[string]int{Strong: 3, Medium: 2, Weak: 1}

// folders groups the files by directory. In one directory a library and version is reported once (the strongest
// evidence, then the first path); a library without a version is covered by the same library's version from another
// file built by the same toolchain (libssl.a beside libcrypto.a); files with no library are Unknown.
func folders(results []fileResult) []Folder {
	sort.Slice(results, func(i, j int) bool { return results[i].rel < results[j].rel })
	byDir := map[string][]fileResult{}
	for _, r := range results {
		dir := path.Dir(r.rel)
		byDir[dir] = append(byDir[dir], r)
	}
	var out []Folder
	for _, dir := range sortedKeys(byDir) {
		folder := Folder{Dir: dir}
		tools := map[string]bool{}
		versioned := map[[2]string]*Package{}
		versionTools := map[string][]string{} // library => toolchains of the files naming a version
		var unversioned []struct {
			pkg   Package
			tools []string
		}
		var rest []Package
		for _, r := range byDir[dir] {
			for _, t := range r.toolchains {
				tools[t] = true
			}
			file := path.Base(r.rel)
			if r.imports {
				continue
			}
			if r.unreadable {
				rest = append(rest, Package{Name: file, Path: file, UncheckedReason: Unreadable})
			}
			if len(r.found) == 0 && !r.unreadable {
				rest = append(rest, Package{Name: file, Path: file, UncheckedReason: Unknown})
				continue
			}
			for _, f := range r.found {
				p := Package{Name: f.lib.Name, Version: f.version, Path: file, Evidence: f.level, Sources: f.sources, UncheckedReason: f.reason}
				switch {
				case f.version != "":
					key := [2]string{f.lib.Name, f.version}
					if prev := versioned[key]; prev == nil || rank[p.Evidence] > rank[prev.Evidence] {
						versioned[key] = &p
					}
					versionTools[f.lib.Name] = append(versionTools[f.lib.Name], strings.Join(r.toolchains, ","))
				case f.reason == NoVersion:
					unversioned = append(unversioned, struct {
						pkg   Package
						tools []string
					}{p, r.toolchains})
				default:
					rest = append(rest, p)
				}
			}
		}
		for _, p := range versioned {
			folder.Packages = append(folder.Packages, *p)
		}
		reported := map[string]bool{}
		for _, u := range unversioned {
			covered := false
			for _, t := range versionTools[u.pkg.Name] {
				covered = covered || t == strings.Join(u.tools, ",")
			}
			if !covered && !reported[u.pkg.Name] {
				folder.Packages = append(folder.Packages, u.pkg)
				reported[u.pkg.Name] = true
			}
		}
		folder.Packages = append(folder.Packages, rest...)
		sort.SliceStable(folder.Packages, func(i, j int) bool {
			a, b := folder.Packages[i], folder.Packages[j]
			if a.Name != b.Name {
				return a.Name < b.Name
			}
			return a.Version < b.Version
		})
		folder.Toolchains = sortedKeys(tools)
		if len(folder.Packages) > 0 {
			out = append(out, folder)
		}
	}
	return out
}

func definesAny(objects []object, symbols []string) bool {
	for _, o := range objects {
		for _, s := range symbols {
			if o.defines[s] {
				return true
			}
		}
	}
	return false
}

func anyOf(set map[string]bool, names []string) bool {
	for _, n := range names {
		if set[n] {
			return true
		}
	}
	return false
}

// sortedKeys: nil for an empty map.
func sortedKeys[V any](m map[string]V) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
