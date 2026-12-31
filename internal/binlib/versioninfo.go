package binlib

import (
	"debug/pe"
	"encoding/binary"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf16"
)

// Limits on the version resource: real ones are 1 to 2 KiB with a few dozen directory entries.
const (
	maxVersionBlob = 64 << 10
	maxDirEntries  = 512
	rtVersion      = 16
)

// versionStrings are the StringFileInfo values read; "fixed:" keys come from VS_FIXEDFILEINFO.
var versionStrings = map[string]bool{"ProductVersion": true, "FileVersion": true, "ProductName": true, "CompanyName": true, "OriginalFilename": true}

// versionInfo reads the VS_VERSIONINFO resource of a PE image (a DLL or an executable): the StringFileInfo values of
// versionStrings and "fixed:ProductVersion", "fixed:FileVersion". nil when there is none or it can't be read. Only
// the directory entries on the way and the blob (at most maxVersionBlob) are read, never the whole resource section
// (an executable's icons); every read is bounded by its section, so a truncated or crafted resource gives nil.
func versionInfo(f *pe.File) map[string]string {
	var dirs []pe.DataDirectory
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		dirs = oh.DataDirectory[:min(oh.NumberOfRvaAndSizes, 16)]
	case *pe.OptionalHeader64:
		dirs = oh.DataDirectory[:min(oh.NumberOfRvaAndSizes, 16)]
	}
	if len(dirs) <= pe.IMAGE_DIRECTORY_ENTRY_RESOURCE || dirs[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress == 0 {
		return nil
	}
	rva := dirs[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress
	s := sectionAt(f, rva) // by address: packers rename .rsrc
	if s == nil {
		return nil
	}
	base := int64(rva - s.VirtualAddress)
	// Type RT_VERSION, then the first name, then the first language: two directories, then a data entry.
	to, ok := dirEntry(s, base, 0, rtVersion)
	for level := 0; ok && level < 2; level++ {
		if to&0x80000000 == 0 {
			return nil
		}
		to, ok = dirEntry(s, base, to&0x7fffffff, -1)
	}
	if !ok || to&0x80000000 != 0 {
		return nil
	}
	e := readAt(s, base+int64(to), 8)
	if e == nil {
		return nil
	}
	blobRVA, size := binary.LittleEndian.Uint32(e), binary.LittleEndian.Uint32(e[4:])
	t := sectionAt(f, blobRVA)
	if t == nil || size > maxVersionBlob {
		return nil
	}
	if b := readAt(t, int64(blobRVA-t.VirtualAddress), int(size)); b != nil {
		return readVersionBlob(b)
	}
	return nil
}

// sectionAt returns the section holding the address.
func sectionAt(f *pe.File, rva uint32) *pe.Section {
	for _, s := range f.Sections {
		if rva >= s.VirtualAddress && rva-s.VirtualAddress < max(s.VirtualSize, s.Size) {
			return s
		}
	}
	return nil
}

// readAt reads n bytes of the section's file data at off, nil when they aren't all there.
func readAt(s *pe.Section, off int64, n int) []byte {
	b := make([]byte, n)
	if _, err := s.ReadAt(b, off); err != nil {
		return nil
	}
	return b
}

// dirEntry returns where the entry with id (-1: the first one) of the resource directory at base+dir points, as an
// offset from base (high bit set: a subdirectory).
func dirEntry(s *pe.Section, base int64, dir uint32, id int) (uint32, bool) {
	h := readAt(s, base+int64(dir), 16)
	if h == nil {
		return 0, false
	}
	n := min(int(binary.LittleEndian.Uint16(h[12:]))+int(binary.LittleEndian.Uint16(h[14:])), maxDirEntries)
	entries := readAt(s, base+int64(dir)+16, n*8)
	for i := 0; i+8 <= len(entries); i += 8 {
		if name := binary.LittleEndian.Uint32(entries[i:]); id < 0 || name == uint32(id) {
			return binary.LittleEndian.Uint32(entries[i+4:]), true
		}
	}
	return 0, false
}

// KnownExecutable reports whether an executable's version resource names a library of the table (its versioninfo
// sources): only such an executable is read in full. It reads the PE headers and the version resource.
func KnownExecutable(r io.ReaderAt) bool {
	f, err := pe.NewFile(r)
	if err != nil {
		return false
	}
	vi := versionInfo(f)
	for _, l := range Libraries {
		for _, s := range l.Sources {
			if s.namesResource(vi) {
				return true
			}
		}
	}
	return false
}

// namesResource: a versioninfo source whose regex matches the resource's ProductName or OriginalFilename.
func (s Source) namesResource(vi map[string]string) bool {
	return s.Kind == "versioninfo" && vi != nil && (s.re.MatchString(vi["ProductName"]) || s.re.MatchString(vi["OriginalFilename"]))
}

// readVersionBlob decodes VS_VERSIONINFO: the fixed part and the first StringTable of StringFileInfo.
func readVersionBlob(b []byte) map[string]string {
	root, _, ok := versionNode(b)
	if !ok || root.key != "VS_VERSION_INFO" {
		return nil
	}
	out := map[string]string{}
	if v := root.value; len(v) >= 24 && binary.LittleEndian.Uint32(v) == 0xFEEF04BD {
		fixed := func(ms, ls uint32) string {
			if ms == 0 && ls == 0 {
				return ""
			}
			return fmt.Sprintf("%d.%d.%d.%d", ms>>16, ms&0xffff, ls>>16, ls&0xffff)
		}
		le := binary.LittleEndian
		if s := fixed(le.Uint32(v[8:]), le.Uint32(v[12:])); s != "" {
			out["fixed:FileVersion"] = s
		}
		if s := fixed(le.Uint32(v[16:]), le.Uint32(v[20:])); s != "" {
			out["fixed:ProductVersion"] = s
		}
	}
	for c := root.children; len(c) > 0; {
		info, rest, ok := versionNode(c)
		if !ok {
			break
		}
		c = rest
		if info.key != "StringFileInfo" {
			continue
		}
		table, _, ok := versionNode(info.children)
		for s := table.children; ok && len(s) > 0; {
			var str versionEntry
			if str, s, ok = versionNode(s); ok && versionStrings[str.key] {
				if v := strings.TrimSpace(utf16String(str.value)); v != "" {
					out[str.key] = cut(v, 120)
				}
			}
		}
		break
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

type versionEntry struct {
	key             string
	value, children []byte
}

// versionNode reads one node (wLength, wValueLength, wType, szKey, padding, Value, padding, Children) and returns the
// bytes after it. A text value's length counts UTF-16 units; it is cut to the node, as some writers count bytes.
func versionNode(b []byte) (n versionEntry, rest []byte, ok bool) {
	if len(b) < 6 {
		return n, nil, false
	}
	length := int(binary.LittleEndian.Uint16(b))
	if length < 6 || length > len(b) {
		return n, nil, false
	}
	valueLen, text := int(binary.LittleEndian.Uint16(b[2:])), binary.LittleEndian.Uint16(b[4:]) == 1
	rest = b[min(align4(length), len(b)):]
	b = b[:length]
	pos := 6
	for pos+1 < len(b) && (b[pos] != 0 || b[pos+1] != 0) {
		pos += 2
	}
	if pos+1 >= len(b) {
		return n, nil, false
	}
	n.key = utf16String(b[6:pos])
	pos = align4(pos + 2)
	if text {
		valueLen *= 2
	}
	end := min(pos+valueLen, len(b))
	if pos > len(b) || !text && pos+valueLen > len(b) {
		return n, nil, false
	}
	n.value = b[pos:end]
	n.children = b[min(align4(end), len(b)):]
	return n, rest, true
}

func align4(n int) int { return (n + 3) &^ 3 }

// utf16String decodes little-endian UTF-16 up to the first NUL.
func utf16String(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// versionText: a version with "." or ", " separators ("1, 3, 1, 0"), an OpenSSL-style letter, then the end or a space
// ("3.0.13 (built ...)"); a glued suffix ("1.3.1.zlib-ng", "3.0.13-dev") is no version.
var versionText = regexp.MustCompile(`^\s*(\d+(?:\s*[.,]\s*\d+){0,5})([a-z]{0,2})(?:\s|$)`)

// normalVersion returns the version as dots, trailing ".0" parts dropped beyond three ("1.3.1.0" is 1.3.1, "1.3.0"
// stays), "" when s is none or all zeros; text is the part of s it was read from (nothing after it leaves the machine).
func normalVersion(s string) (version, text string) {
	m := versionText.FindStringSubmatch(s)
	if m == nil {
		return "", ""
	}
	parts := strings.FieldsFunc(m[1], func(r rune) bool { return r == '.' || r == ',' || r == ' ' || r == '\t' })
	if strings.Trim(strings.Join(parts, ""), "0") == "" {
		return "", ""
	}
	for m[2] == "" && len(parts) > 3 && parts[len(parts)-1] == "0" {
		parts = parts[:len(parts)-1]
	}
	return strings.Join(parts, ".") + m[2], strings.TrimSpace(m[1] + m[2])
}

// resourceVersion returns the version of ProductVersion, else FileVersion, with the field and its text. The fixed
// numbers are read only for a library whose source sets Fixed and only when neither field is there: a field that
// is no version ("3.2.0-alpha1") isn't replaced by them.
func resourceVersion(info map[string]string, fixed bool) (version, field, text string) {
	fields := []string{"ProductVersion", "FileVersion"}
	if fixed && info["ProductVersion"] == "" && info["FileVersion"] == "" {
		fields = []string{"fixed:ProductVersion", "fixed:FileVersion"}
	}
	for _, f := range fields {
		if v, t := normalVersion(info[f]); v != "" {
			return v, f, t
		}
	}
	return "", "", ""
}
