//go:build ignore

// trim writes a small ar archive holding some members of a real one, so tests read real compiler output without
// committing whole libraries. Long names go in a "//" table, ended with "/\n" (GNU) or NUL (-msvc, as MSVC's lib.exe
// writes them); -prefix puts a path before every name (MSVC keeps the object's build path); -scrub overwrites the rest
// of each C string starting with one of the prefixes with "x" (same length: build paths and flags of whoever built it).
//
//	go run testdata/trim.go [-msvc] [-prefix dir/] [-scrub 'OPENSSLDIR: ,compiler: '] <out> <source> <member or #index>...
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

func main() {
	msvc := flag.Bool("msvc", false, "NUL-terminated long names")
	prefix := flag.String("prefix", "", "path put before each member name")
	scrub := flag.String("scrub", "", "comma-separated string prefixes whose rest is overwritten")
	flag.Parse()
	out, source, want := flag.Arg(0), flag.Arg(1), flag.Args()[2:]
	members, err := read(source)
	if err != nil {
		fail(err)
	}
	var keep []member
	for _, w := range want {
		found := false
		for i, m := range members {
			if m.name == w || w == "#"+strconv.Itoa(i) {
				for _, p := range strings.Split(*scrub, ",") {
					overwrite(m.data, p)
				}
				keep = append(keep, m)
				found = true
				break
			}
		}
		if !found {
			fail(fmt.Errorf("%s: no member %s", source, w))
		}
	}
	end := "/\n"
	if *msvc {
		end = "\x00"
	}
	var names bytes.Buffer
	var body bytes.Buffer
	for _, m := range keep {
		name := *prefix + m.name + "/"
		if len(name) > 16 {
			name = "/" + strconv.Itoa(names.Len())
			names.WriteString(*prefix + m.name + end)
		}
		header(&body, name, len(m.data))
		body.Write(m.data)
		if len(m.data)%2 == 1 {
			body.WriteByte('\n')
		}
	}
	var file bytes.Buffer
	file.WriteString("!<arch>\n")
	if names.Len() > 0 {
		if names.Len()%2 == 1 {
			names.WriteByte('\n')
		}
		header(&file, "//", names.Len())
		file.Write(names.Bytes())
	}
	file.Write(body.Bytes())
	if err := os.WriteFile(out, file.Bytes(), 0o644); err != nil {
		fail(err)
	}
}

// overwrite replaces what follows each occurrence of prefix, up to the string's NUL, with "x".
func overwrite(data []byte, prefix string) {
	if prefix == "" {
		return
	}
	for at := 0; ; {
		i := bytes.Index(data[at:], []byte(prefix))
		if i < 0 {
			return
		}
		at += i + len(prefix)
		for ; at < len(data) && data[at] != 0; at++ {
			data[at] = 'x'
		}
	}
}

func header(w io.Writer, name string, size int) {
	fmt.Fprintf(w, "%-16s%-12s%-6s%-6s%-8s%-10d`\n", name, "0", "0", "0", "644", size)
}

type member struct {
	name string
	data []byte
}

// read lists the members by their plain names (the build path dropped), the symbol index left out.
func read(p string) ([]member, error) {
	raw, err := os.ReadFile(p)
	if err != nil || !bytes.HasPrefix(raw, []byte("!<arch>\n")) {
		return nil, fmt.Errorf("%s: not an ar archive (%v)", p, err)
	}
	var out []member
	var names []byte
	for off := 8; off+60 <= len(raw); {
		h := raw[off : off+60]
		size, _ := strconv.Atoi(strings.TrimSpace(string(h[48:58])))
		name := strings.TrimRight(string(h[:16]), " ")
		data := raw[off+60 : off+60+size]
		switch {
		case name == "//":
			names = data
		case name == "/" || name == "/SYM64/":
		case strings.HasPrefix(name, "/"):
			at, _ := strconv.Atoi(name[1:])
			n := names[at:]
			if i := bytes.IndexAny(n, "\n\x00"); i >= 0 {
				n = n[:i]
			}
			out = append(out, member{base(strings.TrimSuffix(string(n), "/")), data})
		default:
			out = append(out, member{base(strings.TrimSuffix(name, "/")), data})
		}
		off += 60 + size + size%2
	}
	return out, nil
}

func base(name string) string {
	return name[strings.LastIndexAny(name, `/\`)+1:]
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
