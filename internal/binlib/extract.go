package binlib

import (
	"debug/elf"
	"debug/pe"
	"encoding/binary"
	"io"
	"path"
	"strings"
)

// object is what one compiled object (an archive member, a shared library) tells: the strings of its data sections,
// the symbols it defines, the bytes at the symbols the library table reads, and its compiler notes (.comment).
type object struct {
	name     string // base name, no build path ("lzo_util.c.o")
	strs     []string
	defines  map[string]bool
	at       map[string][]byte // first bytes at a wanted symbol (code or data), cut to the symbol's size when known
	comments []string
	// versionInfo: a DLL's or executable's version resource (ProductName, ProductVersion, ...), nil without one.
	versionInfo map[string]string
}

// atBytes is how much is kept at a wanted symbol: a short function returning a constant (a stack canary check
// included), or a 64-bit constant.
const atBytes = 64

// minString: "1.4" (zlib's version) is three characters.
const minString = 3

// readObject reads one object: ELF (debug/elf), PE or COFF (debug/pe, which takes a bare COFF object too), or, when it
// is neither or can't be parsed (LTO bitcode, MSVC /bigobj), only the strings of all its bytes.
func readObject(name string, r io.ReaderAt, size int64, want map[string]bool) object {
	o := object{name: baseName(name), defines: map[string]bool{}, at: map[string][]byte{}}
	magic := make([]byte, 4)
	_, _ = r.ReadAt(magic, 0)
	switch {
	case string(magic) == elf.ELFMAG:
		if f, err := elf.NewFile(r); err == nil {
			o.readELF(f, want)
			return o
		}
	case string(magic[:2]) == "MZ" || coffMachine(magic):
		if f, err := pe.NewFile(r); err == nil {
			o.readPE(f, want)
			return o
		}
	}
	raw := make([]byte, size)
	if _, err := r.ReadAt(raw, 0); err == nil || err == io.EOF {
		o.strs = stringsIn(raw)
	}
	return o
}

func (o *object) readELF(f *elf.File, want map[string]bool) {
	data := map[int][]byte{}
	section := func(i int) []byte {
		if _, ok := data[i]; !ok && i < len(f.Sections) {
			data[i], _ = f.Sections[i].Data()
		}
		return data[i]
	}
	for i, s := range f.Sections {
		switch {
		case s.Name == ".comment":
			o.comments = append(o.comments, stringsIn(section(i))...)
		case s.Type == elf.SHT_PROGBITS && s.Flags&elf.SHF_ALLOC != 0 && s.Flags&elf.SHF_EXECINSTR == 0:
			o.strs = append(o.strs, stringsIn(section(i))...)
		}
	}
	syms, _ := f.Symbols()
	dyn, _ := f.DynamicSymbols() // a stripped shared library keeps only these
	for _, s := range append(syms, dyn...) {
		if s.Name == "" || s.Section == elf.SHN_UNDEF || s.Section >= elf.SHN_LORESERVE {
			continue
		}
		o.defines[s.Name] = true
		if want[s.Name] && o.at[s.Name] == nil && int(s.Section) < len(f.Sections) {
			sec := f.Sections[s.Section]
			o.at[s.Name] = slice(section(int(s.Section)), s.Value-sec.Addr, s.Size)
		}
	}
}

func (o *object) readPE(f *pe.File, want map[string]bool) {
	data := map[int][]byte{}
	section := func(i int) []byte {
		if _, ok := data[i]; !ok && i < len(f.Sections) {
			data[i], _ = f.Sections[i].Data()
		}
		return data[i]
	}
	for i, s := range f.Sections {
		if s.Characteristics&pe.IMAGE_SCN_CNT_INITIALIZED_DATA != 0 && s.Characteristics&pe.IMAGE_SCN_CNT_CODE == 0 &&
			!strings.HasPrefix(s.Name, ".debug") && s.Name != ".drectve" {
			o.strs = append(o.strs, stringsIn(section(i))...)
		}
	}
	o.versionInfo = versionInfo(f)
	for _, s := range f.Symbols {
		if s.SectionNumber <= 0 || s.Name == "" {
			continue
		}
		name := s.Name
		if f.Machine == pe.IMAGE_FILE_MACHINE_I386 { // 32-bit C names carry a leading underscore
			name = strings.TrimPrefix(name, "_")
		}
		o.defines[name] = true
		if want[name] && o.at[name] == nil && s.StorageClass == symClassExternal {
			o.at[name] = slice(section(int(s.SectionNumber)-1), uint64(s.Value), 0)
		}
	}
}

// slice returns up to atBytes at off, or size bytes when size is known and smaller.
func slice(data []byte, off, size uint64) []byte {
	if off >= uint64(len(data)) {
		return nil
	}
	n := uint64(atBytes)
	if size > 0 && size < n {
		n = size
	}
	return data[off:min(off+n, uint64(len(data)))]
}

// coffMachine reports whether the first bytes look like a bare COFF object's machine field (x86, x86-64, ARM64,
// ARM Thumb-2): an MSVC .obj inside a .lib.
func coffMachine(b []byte) bool {
	switch binary.LittleEndian.Uint16(b) {
	case pe.IMAGE_FILE_MACHINE_I386, pe.IMAGE_FILE_MACHINE_AMD64, pe.IMAGE_FILE_MACHINE_ARM64, pe.IMAGE_FILE_MACHINE_ARMNT:
		return true
	}
	return false
}

// isImportMember reports whether an MSVC .lib member is a short import object (00 00 FF FF, version 0): a DLL's
// function name, no code. /bigobj objects share the signature with a version of 1 or more.
func isImportMember(b []byte) bool {
	return len(b) >= 6 && b[0] == 0 && b[1] == 0 && b[2] == 0xFF && b[3] == 0xFF && binary.LittleEndian.Uint16(b[4:6]) == 0
}

// stringsIn returns the NUL-terminated printable ASCII runs of at least minString characters (C string literals).
func stringsIn(b []byte) []string {
	var out []string
	start := -1
	for i, c := range b {
		printable := c >= 0x20 && c < 0x7f || c == '\t'
		switch {
		case printable && start < 0:
			start = i
		case c == 0 && start >= 0 && i-start >= minString:
			out = append(out, string(b[start:i]))
			start = -1
		case !printable:
			start = -1
		}
	}
	return out
}

// baseName drops the build path an archive keeps for a member ("../../extern-build/.../lzo_util.c.obj"): it tells
// where someone's build ran, which never leaves the machine.
func baseName(name string) string {
	return path.Base(strings.ReplaceAll(strings.TrimRight(name, "/"), "\\", "/"))
}

// symClassExternal: IMAGE_SYM_CLASS_EXTERNAL, a COFF symbol other objects can link to (debug/pe has no constant).
const symClassExternal = 2
