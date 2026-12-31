package binlib

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestNormalVersion(t *testing.T) {
	for in, want := range map[string]string{
		"1, 2, 3, 0":          "1.2.3",
		"2, 30, 10, 0":        "2.30.10",
		"1.3.1.0":             "1.3.1",
		"3.0.0.0":             "3.0.0",
		"1.3.0":               "1.3.0",
		"1.1.1w":              "1.1.1w",
		"3.13.1150.1013":      "3.13.1150.1013",
		"3.0.13 (built 2024)": "3.0.13",
		"1.3.1.zlib-ng":       "",
		"3.0.13-dev":          "",
		"0.0.0.0":             "",
		"":                    "",
		"garbage":             "",
	} {
		if got, _ := normalVersion(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// resourceLayout returns zlib1.dll's bytes and the file offsets of its resource directory, the data entry of its
// version resource and the blob (windres writes one type, one name, one language).
func resourceLayout(t *testing.T) (raw []byte, root, entry, blob int) {
	t.Helper()
	raw, err := os.ReadFile("testdata/pe/zlib1.dll")
	if err != nil {
		t.Fatal(err)
	}
	f, err := pe.NewFile(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	rva := f.OptionalHeader.(*pe.OptionalHeader64).DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress
	for _, s := range f.Sections {
		if rva >= s.VirtualAddress && rva < s.VirtualAddress+s.VirtualSize {
			le := binary.LittleEndian
			root = int(s.Offset + rva - s.VirtualAddress)
			to := func(dir int) int { return int(le.Uint32(raw[dir+16+4:]) & 0x7fffffff) }
			entry = root + to(root+to(root+to(root)))
			blob = int(s.Offset + le.Uint32(raw[entry:]) - s.VirtualAddress)
			return raw, root, entry, blob
		}
	}
	t.Fatal("no resource section")
	return
}

// TestMalformedVersionResource: a damaged resource gives no version information and no panic; the file is still read.
func TestMalformedVersionResource(t *testing.T) {
	raw, root, entry, blob := resourceLayout(t)
	read := func(b []byte) object { return readObject("zlib1.dll", bytes.NewReader(b), int64(len(b)), nil) }
	want := map[string]string{"FileVersion": "1.3.1", "ProductVersion": "1.3.1", "ProductName": "zlib", "OriginalFilename": "zlib1.dll", "fixed:FileVersion": "1.3.1.0", "fixed:ProductVersion": "1.3.1.0"}
	if got := read(raw).versionInfo; !reflect.DeepEqual(got, want) {
		t.Fatalf("intact: %q", got)
	}
	le := binary.LittleEndian
	for name, damage := range map[string]func(b []byte) []byte{
		"truncated in the blob":         func(b []byte) []byte { return b[:blob+40] },
		"truncated in the directory":    func(b []byte) []byte { return b[:root+20] },
		"blob address outside the file": func(b []byte) []byte { le.PutUint32(b[entry:], 0xffffff00); return b },
		"blob over the size cap":        func(b []byte) []byte { le.PutUint32(b[entry+4:], maxVersionBlob+1); return b },
		"blob length over its size":     func(b []byte) []byte { le.PutUint16(b[blob:], 0xffff); return b },
		"65,535 directory entries":      func(b []byte) []byte { le.PutUint16(b[root+14:], 0xffff); le.PutUint32(b[root+16:], 1); return b },
		"a directory pointing at itself": func(b []byte) []byte {
			le.PutUint32(b[root+16+4:], 0x80000000)
			return b
		},
		"a data entry where a directory belongs": func(b []byte) []byte {
			le.PutUint32(b[root+16+4:], uint32(entry-root))
			return b
		},
		"bad key": func(b []byte) []byte { b[blob+6] = 'X'; return b },
	} {
		b := damage(bytes.Clone(raw))
		if got := read(b).versionInfo; got != nil {
			t.Errorf("%s: %q", name, got)
		}
	}
	// A damaged fixed part loses only the fixed numbers.
	b := bytes.Clone(raw)
	le.PutUint32(b[blob+40:], 0xdeadbeef)
	if got := read(b).versionInfo; got["ProductVersion"] != "1.3.1" || got["fixed:ProductVersion"] != "" {
		t.Errorf("bad signature: %q", got)
	}
}

// FuzzVersionInfo: no input crashes the read of a DLL (go test -fuzz=FuzzVersionInfo ./internal/binlib).
func FuzzVersionInfo(f *testing.F) {
	seeds, _ := filepath.Glob("testdata/pe/*.*")
	for _, p := range seeds {
		if raw, err := os.ReadFile(p); err == nil {
			f.Add(raw)
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		o := readObject("x.dll", bytes.NewReader(b), int64(len(b)), nil)
		for k, v := range o.versionInfo {
			if len([]rune(v)) > 120 || !versionStrings[k] && k != "fixed:FileVersion" && k != "fixed:ProductVersion" {
				t.Errorf("%q: %q", k, v)
			}
		}
	})
}
