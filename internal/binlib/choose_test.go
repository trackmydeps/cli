package binlib

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func library(name string) *Library {
	for _, l := range Libraries {
		if l.Name == name {
			return l
		}
	}
	panic(name)
}

// TestEvidenceLevels: the traps the real files don't show on their own.
func TestEvidenceLevels(t *testing.T) {
	zstd := object{name: "zstd_common.c.o", strs: []string{"1.6.0"}, defines: map[string]bool{"ZSTD_versionString": true, "ZSTD_versionNumber": true}, at: map[string][]byte{}}
	mariadb := object{name: "mariadb_lib.c.o", strs: []string{"3.4.11", "10.8.8"}, defines: map[string]bool{"mariadb_get_infov": true}, at: map[string][]byte{}}
	dll := func(name string, strs []string, defines []string, info ...string) object {
		o := object{name: name, strs: strs, defines: map[string]bool{}, at: map[string][]byte{}, versionInfo: map[string]string{}}
		for _, d := range defines {
			o.defines[d] = true
		}
		for i := 0; i+1 < len(info); i += 2 {
			o.versionInfo[info[i]] = info[i+1]
		}
		return o
	}
	zlibName := []string{"ProductName", "zlib"}
	for _, c := range []struct {
		name    string
		lib     string
		objects []object
		header  string // a version from a header of the tree
		want    found
	}{
		{"a bare number alone is weak", "zstd", []object{zstd}, "",
			found{version: "1.6.0", level: Weak, sources: []string{`zstd_common.c.o: "1.6.0"`}}},
		{"MariaDB's two bare numbers without mysql_get_client_version are a conflict", "mariadb-connector-c", []object{mariadb}, "",
			found{reason: Conflict, sources: []string{`mariadb_lib.c.o: "10.8.8"`, `mariadb_lib.c.o: "3.4.11"`}}},
		{"no source is no version", "freetype", []object{{name: "ftinit.c.o", defines: map[string]bool{"FT_Init_FreeType": true}}}, "",
			found{reason: NoVersion}},
		{"the version resource alone is medium", "freetype", []object{dll("freetype.dll", nil, nil, "ProductName", "FreeType", "ProductVersion", "2.13.3")}, "",
			found{version: "2.13.3", level: Medium, sources: []string{`freetype.dll: ProductVersion "2.13.3"`}}},
		{"OriginalFilename names it too; FileVersion without ProductVersion", "zlib", []object{dll("z.dll", nil, nil, "OriginalFilename", "zlib", "FileVersion", "1, 3, 1, 0")}, "",
			found{version: "1.3.1", level: Medium, sources: []string{`z.dll: FileVersion "1, 3, 1, 0"`}}},
		{"the resource and a string agree: strong", "zlib", []object{dll("zlib1.dll", []string{"deflate 1.3.1 Copyright 1995-2024 Jean-loup Gailly and Mark Adler"}, nil, append(zlibName, "ProductVersion", "1.3.1")...)}, "",
			found{version: "1.3.1", level: Strong, sources: []string{`zlib1.dll: "deflate 1.3.1 Copyright"`, `zlib1.dll: ProductVersion "1.3.1"`}}},
		{"a string wins over a disagreeing resource", "zlib", []object{dll("zlib1.dll", []string{"deflate 1.3.1 Copyright 1995-2024 Jean-loup Gailly and Mark Adler"}, nil, append(zlibName, "ProductVersion", "1.2.13")...)}, "",
			found{version: "1.3.1", level: Medium, sources: []string{`zlib1.dll: "deflate 1.3.1 Copyright"`}}},
		{"disagreeing strings stay a conflict, the resource unread", "zlib", []object{dll("zlib1.dll", []string{" deflate 1.3.1 Copyright", " inflate 1.2.13 Copyright"}, nil, append(zlibName, "ProductVersion", "1.3.1")...)}, "",
			found{reason: Conflict, sources: []string{`zlib1.dll: "inflate 1.2.13 Copyright"`, `zlib1.dll: "deflate 1.3.1 Copyright"`}}},
		{"the resource wins over a bare number, which confirms it when they agree", "zlib", []object{dll("zlib1.dll", []string{"1.3.1"}, []string{"zlibVersion"}, append(zlibName, "ProductVersion", "1.3.1")...)}, "",
			found{version: "1.3.1", level: Strong, sources: []string{`zlib1.dll: "1.3.1"`, `zlib1.dll: ProductVersion "1.3.1"`}}},
		{"a bare number disagreeing with the resource is dropped", "zlib", []object{dll("zlib1.dll", []string{"1.2.13"}, []string{"zlibVersion"}, append(zlibName, "ProductVersion", "1.3.1")...)}, "",
			found{version: "1.3.1", level: Medium, sources: []string{`zlib1.dll: ProductVersion "1.3.1"`}}},
		{"a header agreeing with the resource: strong", "zlib", []object{dll("zlib1.dll", nil, nil, append(zlibName, "ProductVersion", "1.3.1")...)}, "1.3.1",
			found{version: "1.3.1", level: Strong, sources: []string{`zlib1.dll: ProductVersion "1.3.1"`, `zlib.h: 1.3.1`}}},
		{"a header disagreeing with the resource: a conflict", "zlib", []object{dll("zlib1.dll", nil, nil, append(zlibName, "ProductVersion", "1.3.1")...)}, "1.2.13",
			found{reason: Conflict, sources: []string{`zlib.h: 1.2.13`, `zlib1.dll: ProductVersion "1.3.1"`}}},
		{"the fixed numbers where the library opts in", "freetype", []object{dll("freetype.dll", nil, nil, "ProductName", "FreeType", "fixed:ProductVersion", "2.13.3.0")}, "",
			found{version: "2.13.3", level: Medium, sources: []string{`freetype.dll: fixed:ProductVersion "2.13.3.0"`}}},
		{"no fixed numbers otherwise (Python's hold a build number)", "python", []object{dll("python313.dll", nil, nil, "ProductName", "Python", "fixed:ProductVersion", "3.13.1150.1013")}, "",
			found{reason: NoVersion}},
		{"no fixed numbers in place of a field that is no version", "freetype", []object{dll("freetype.dll", nil, nil, "ProductName", "FreeType", "ProductVersion", "2.14.0-rc1", "fixed:ProductVersion", "2.14.0.0")}, "",
			found{reason: NoVersion}},
		{"only the version text is sent, not what follows it", "openssl", []object{dll("libssl-3.dll", nil, nil, "ProductName", "The OpenSSL Toolkit", "ProductVersion", `3.0.13 (built in C:\\Users\\me)`)}, "",
			found{version: "3.0.13", level: Medium, sources: []string{`libssl-3.dll: ProductVersion "3.0.13"`}}},
		{"SDL by its file name only: SDL_image carries SDL's product name", "sdl", []object{dll("SDL2_image.dll", nil, nil, "ProductName", "Simple DirectMedia Layer", "OriginalFilename", "SDL_image.dll", "ProductVersion", "2, 8, 4, 0")}, "",
			found{reason: NoVersion}},
		{"a glued suffix is no version", "zlib", []object{dll("zlib1.dll", nil, nil, append(zlibName, "ProductVersion", "1.3.1.zlib-ng")...)}, "",
			found{reason: NoVersion}},
	} {
		l := library(c.lib)
		cands, _ := l.candidates(c.objects)
		if c.header != "" {
			cands = append(cands, candidate{c.header, "header", "zlib.h: " + c.header})
		}
		got := choose(l, cands)
		c.want.lib = l
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v", c.name, got)
		}
	}
}

func TestMovImm(t *testing.T) {
	for _, c := range []struct {
		name string
		code string
		want uint64
		ok   bool
	}{
		{"mov eax; ret", "\xb8\x80\x10\x00\x00\xc3", 0x1080, true},
		{"endbr64 first", "\xf3\x0f\x1e\xfa\xb8\x68\x29\x00\x00\xc3", 10600, true},
		{"frame pointer", "\x55\x48\x89\xe5\xb8\xcb\x76\x00\x00\x5d\xc3", 30411, true},
		{"stack canary", "\x48\x83\xec\x18\x75\x0a\xb8\x80\x10\x00\x00\x48\x83\xc4\x18\xc3", 0x1080, true},
		{"a jump to the real function", "\xff\x25\x00\x00\x00\x00", 0, false},
		{"a constant that isn't returned", "\xb8\x01\x00\x00\x00\x89\xc7\xe8", 0, false},
	} {
		got, ok := movImm([]byte(c.code))
		if got != c.want || ok != c.ok {
			t.Errorf("%s: got %#x %v", c.name, got, ok)
		}
	}
}

// TestDecode: OpenSSL 1.x packs a patch letter, so its number is left alone (min); LZO prints the minor with two digits.
func TestDecode(t *testing.T) {
	openssl := library("openssl").Sources[1]
	if v, ok := openssl.decode(0x30500090); v != "3.5.9" || !ok {
		t.Errorf("OpenSSL 3.5.9: %q %v", v, ok)
	}
	if _, ok := openssl.decode(0x101010bf); ok {
		t.Error("OpenSSL 1.1.1k must not be decoded")
	}
	if v, _ := library("lzo").Sources[1].decode(0x20a0); v != "2.10" {
		t.Errorf("LZO 2.10: %q", v)
	}
}

// TestTableIsValid: every entry has a name, identifying symbols and well-formed sources.
func TestTableIsValid(t *testing.T) {
	seen := map[string]bool{}
	for _, l := range Libraries {
		// An entry without symbols, sources or header names a library for Conan and vcpkg only (never found in files).
		manifestOnly := len(l.Symbols) == 0 && len(l.Sources) == 0 && l.Header == nil
		if l.Name == "" || seen[l.Name] || len(l.Symbols) == 0 && !manifestOnly {
			t.Errorf("%q: needs a unique name and identifying symbols (or none of symbols, sources, header)", l.Name)
		}
		seen[l.Name] = true
		for _, s := range l.Sources {
			switch s.Kind {
			case "string", "buildinfo", "bare", "comment":
				if s.re == nil || s.re.NumSubexp() < 1 || (s.Kind == "bare" || s.Kind == "comment") && s.Symbol == "" {
					t.Errorf("%s: %s source needs a regex with a group (and a symbol for bare/comment)", l.Name, s.Kind)
				}
			case "function", "data":
				if s.Symbol == "" || len(s.Parts) == 0 || s.Format == "" {
					t.Errorf("%s: %s source needs symbol, parts and format", l.Name, s.Kind)
				}
			case "versioninfo":
				if s.re == nil || s.Symbol != "" {
					t.Errorf("%s: versioninfo source needs a name regex and no symbol", l.Name)
				}
			default:
				t.Errorf("%s: unknown kind %q", l.Name, s.Kind)
			}
			if s.Fixed && s.Kind != "versioninfo" {
				t.Errorf("%s: fixed is for versioninfo only", l.Name)
			}
		}
	}
}

// Aliases (Conan's and vcpkg's names, read by the engine) name one library each.
func TestAliasesAreUnique(t *testing.T) {
	var table []struct {
		Name    string   `json:"name"`
		Aliases []string `json:"aliases"`
	}
	if err := json.Unmarshal(librariesJSON, &table); err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for _, l := range table {
		for _, name := range append([]string{l.Name}, l.Aliases...) {
			if other, ok := seen[strings.ToLower(name)]; ok {
				t.Errorf("%s of %s is also %s's", name, l.Name, other)
			}
			seen[strings.ToLower(name)] = l.Name
		}
	}
}
