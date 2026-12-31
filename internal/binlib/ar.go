package binlib

import (
	"bytes"
	"errors"
	"io"
	"strconv"
	"strings"
)

// arMagic starts a Unix ar archive (.a) and an MSVC static or import library (.lib); thin archives ("!<thin>\n")
// hold no members and aren't read.
const arMagic = "!<arch>\n"

// member is one file inside an ar archive: its name and where its data is.
type member struct {
	name      string
	off, size int64
}

// arMembers lists an archive's members, without the symbol index ("/", "/SYM64/", "__.SYMDEF") and the long name
// table ("//"). Names are resolved for the GNU ("name/", "/123" into "//"), MSVC (the same, NUL-terminated) and BSD
// ("#1/12", the name before the data) variants.
func arMembers(r io.ReaderAt, size int64) ([]member, error) {
	magic := make([]byte, len(arMagic))
	if _, err := r.ReadAt(magic, 0); err != nil || string(magic) != arMagic {
		return nil, errors.New("not an ar archive")
	}
	var members []member
	var longNames []byte
	hdr := make([]byte, 60)
	for off := int64(len(arMagic)); off+60 <= size; {
		if _, err := r.ReadAt(hdr, off); err != nil {
			return members, err
		}
		if string(hdr[58:60]) != "`\n" {
			return members, errors.New("corrupt ar header")
		}
		n, err := strconv.ParseInt(strings.TrimSpace(string(hdr[48:58])), 10, 64)
		if err != nil || n < 0 || off+60+n > size {
			return members, errors.New("corrupt ar member size")
		}
		name := strings.TrimRight(string(hdr[:16]), " ")
		data := off + 60
		next := data + n + n%2
		switch {
		case name == "//":
			longNames = make([]byte, n)
			if _, err := r.ReadAt(longNames, data); err != nil {
				return members, err
			}
		case name == "/" || name == "/SYM64/" || strings.HasPrefix(name, "__.SYMDEF") || name == "/<ECSYMBOLS>/" || name == "/<HYBRIDMAP>/":
		case strings.HasPrefix(name, "#1/"):
			l, err := strconv.ParseInt(name[3:], 10, 64)
			if err != nil || l < 0 || l > n {
				return members, errors.New("corrupt BSD ar name")
			}
			raw := make([]byte, l)
			if _, err := r.ReadAt(raw, data); err != nil {
				return members, err
			}
			members = append(members, member{name: string(bytes.TrimRight(raw, "\x00")), off: data + l, size: n - l})
		case len(name) > 1 && name[0] == '/' && isDigits(name[1:]):
			at, _ := strconv.Atoi(name[1:])
			members = append(members, member{name: longName(longNames, at), off: data, size: n})
		default:
			members = append(members, member{name: strings.TrimSuffix(name, "/"), off: data, size: n})
		}
		off = next
	}
	return members, nil
}

// longName reads the name at offset at of the long name table: GNU ends it with "/\n", MSVC with NUL.
func longName(table []byte, at int) string {
	if at < 0 || at >= len(table) {
		return ""
	}
	name := table[at:]
	if end := bytes.IndexAny(name, "\n\x00"); end >= 0 {
		name = name[:end]
	}
	return strings.TrimSuffix(string(name), "/")
}

func isDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}
