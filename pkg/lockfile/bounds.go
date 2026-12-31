package lockfile

import (
	"bytes"
	"strings"
	"unicode/utf8"
)

// What a JSON or TOML lockfile or manifest may hold before it is decoded, like the engine's Data::MAX_COLLECTIONS and
// Data::MAX_VALUES: decoded, each value costs memory the file's size doesn't show ("[1]," is 4 bytes). Real lockfiles
// hold at most 23,449 collections and 70,142 values (airflow's uv.lock).
const (
	maxCollections = 150_000 // arrays and maps (TOML: a table each time a header or dotted key names it)
	maxValues      = 600_000 // values; JSON counts its commas outside strings
	maxJSONDepth   = 512     // PHP's json_decode() default depth
)

func tooManyCollections(file string) error {
	return invalid("%s holds more than %s arrays and maps, the most the scanner reads in one file.", file, thousands(maxCollections))
}

func tooManyValues(file string) error {
	return invalid("%s holds more than %s values, the most the scanner reads in one file.", file, thousands(maxValues))
}

// assertJSONBounds is the engine's check in Data::json(), before json_decode().
func assertJSONBounds(content []byte, file string) error {
	if outsideStrings(content, "[{", maxCollections) > maxCollections {
		return tooManyCollections(file)
	}
	if outsideStrings(content, ",", maxValues) > maxValues {
		return tooManyValues(file)
	}
	return nil
}

// outsideStrings counts the chars standing outside JSON strings, up to one past limit (the engine's
// Data::outsideStrings()).
func outsideStrings(content []byte, chars string, limit int) int {
	// Every one first: a file under the limit with its strings stops here.
	count := 0
	for i := 0; i < len(chars); i++ {
		count += bytes.Count(content, []byte{chars[i]})
	}
	if count <= limit {
		return count
	}
	count = 0
	length := len(content)
	for at := 0; at < length; at++ {
		i := bytes.IndexAny(content[at:], `"`+chars)
		if i < 0 {
			break
		}
		if at += i; content[at] != '"' {
			if count++; count > limit {
				break
			}
			continue
		}
		// To the closing quote, past escaped characters.
		for {
			j := -1
			if at+1 < length {
				j = bytes.IndexAny(content[at+1:], `"\`)
			}
			if j < 0 {
				at = length
				break
			}
			if at += 1 + j; content[at] != '\\' {
				break
			}
			at++
		}
	}
	return count
}

// tomlBounds walks TOML like the engine's reader (Toml.php) without building anything: it counts collections and
// values where that reader does, and fails where it fails, so the CLI refuses what the engine refuses before the TOML
// library decodes it. The engine's syntax errors are "expected ... on line N".
type tomlBounds struct {
	s, file                     string
	at, depth, collections, val int
	tail                        string // the last two bytes of the string being read
}

type tomlStop struct{ err error }

// The engine's regexes as character sets: "[A-Za-z0-9_-]+" (a bare key), "[+-]?[0-9A-Za-z_.:+-]+" (a number, date or
// time) and its time after a space, "(?: (?=\d\d:)[0-9:.Z+-]+)?".
const (
	tomlWord    = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"
	tomlBareKey = tomlWord + "-"
	tomlNumber  = tomlWord + ".:+-"
	tomlClock   = "0123456789:.Z+-"
)

var tomlHex = map[byte]int{'u': 4, 'U': 8, 'x': 2}

func assertTOMLBounds(content []byte, file string) (err error) {
	t := &tomlBounds{s: strings.ReplaceAll(string(content), "\r\n", "\n"), file: file}
	defer func() {
		if r := recover(); r != nil {
			stop, ok := r.(tomlStop)
			if !ok {
				panic(r)
			}
			err = stop.err
		}
	}()
	t.document()
	return nil
}

func (t *tomlBounds) peek(offset int) byte {
	if t.at+offset < len(t.s) {
		return t.s[t.at+offset]
	}
	return 0
}

func (t *tomlBounds) document() {
	for {
		t.skip(true)
		if t.at >= len(t.s) {
			return
		}
		if t.s[t.at] == '[' {
			array := t.peek(1) == '['
			t.at++
			if array {
				t.at++
			}
			parts := t.key()
			if array {
				t.expect("]]")
			} else {
				t.expect("]")
			}
			t.collect(parts + b2i(array)) // at most; an existing table counts again
		} else {
			parts := t.key()
			t.expect("=")
			t.value()
			t.collect(parts - 1)
		}
		t.skip(false)
		if t.at < len(t.s) && t.s[t.at] != '\n' {
			t.fail("end of line")
		}
	}
}

// key reads bare or quoted parts joined by dots and returns how many.
func (t *tomlBounds) key() int {
	parts := 0
	for {
		t.skip(false)
		if c := t.peek(0); c == '"' || c == '\'' {
			t.str()
		} else if n := span(t.s[t.at:], tomlBareKey); n > 0 {
			t.at += n
		} else {
			t.fail("a key")
		}
		parts++
		t.skip(false)
		if t.peek(0) != '.' {
			return parts
		}
		t.at++
	}
}

func (t *tomlBounds) value() {
	if t.val++; t.val > maxValues {
		panic(tomlStop{tooManyValues(t.file)})
	}
	t.skip(false)
	switch t.peek(0) {
	case '"', '\'':
		t.str()
	case '[':
		t.at++
		t.nest()
		for {
			t.skip(true)
			if t.peek(0) == ']' {
				t.at++
				t.depth--
				return
			}
			t.value()
			t.skip(true)
			if t.peek(0) == ',' {
				t.at++
			} else if t.peek(0) != ']' {
				t.fail(`"," or "]"`)
			}
		}
	case '{':
		t.at++
		t.nest()
		for {
			t.skip(true)
			if t.peek(0) == '}' {
				t.at++
				t.depth--
				return
			}
			parts := t.key()
			t.expect("=")
			t.value()
			t.collect(parts - 1)
			t.skip(true)
			if t.peek(0) == ',' {
				t.at++
			} else if t.peek(0) != '}' {
				t.fail(`"," or "}"`)
			}
		}
	default:
		for _, b := range []string{"true", "false"} {
			if strings.HasPrefix(t.s[t.at:], b) && !strings.ContainsRune(tomlWord, rune(t.peek(len(b)))) {
				t.at += len(b)
				return
			}
		}
		// Numbers, dates and times: one run of their characters.
		n := span(t.s[t.at:], tomlNumber)
		if n == 0 {
			t.fail("a value")
		}
		if t.at += n; t.peek(0) == ' ' && isDigit(t.peek(1)) && isDigit(t.peek(2)) && t.peek(3) == ':' {
			t.at += 1 + span(t.s[t.at+1:], tomlClock)
		}
	}
}

// str reads a string of any of the four forms.
func (t *tomlBounds) str() {
	quote := t.s[t.at]
	q := string(quote)
	multi := strings.HasPrefix(t.s[t.at:], q+q+q)
	end := q
	if multi {
		t.at += 3
		end = q + q + q
		if t.peek(0) == '\n' {
			t.at++ // a newline right after the opening quotes is trimmed
		}
	} else {
		t.at++
	}
	stops := q
	if quote == '"' {
		stops += `\`
	}
	if !multi {
		stops += "\n"
	}
	t.tail = ""
	for {
		if t.at >= len(t.s) || !multi && t.s[t.at] == '\n' {
			t.fail("the end of the string")
		}
		if strings.HasPrefix(t.s[t.at:], end) {
			t.at += len(end)
			// Up to two quotes may close a multi-line string ("""a"""" is 'a"').
			for multi && t.peek(0) == quote && t.tail != q+q {
				t.out(q)
				t.at++
			}
			return
		}
		if quote == '"' && t.s[t.at] == '\\' {
			t.out(t.escape(multi))
			continue
		}
		run := max(1, cspan(t.s[t.at:], stops))
		t.out(t.s[t.at : t.at+run])
		t.at += run
	}
}

func (t *tomlBounds) out(s string) {
	t.tail += s
	if len(t.tail) > 2 {
		t.tail = t.tail[len(t.tail)-2:]
	}
}

func (t *tomlBounds) escape(multi bool) string {
	next := t.peek(1)
	if multi {
		// A line-ending backslash: the newline and the whitespace after it go.
		if after := t.at + 1 + span(t.s[t.at+1:], " \t"); after < len(t.s) && t.s[after] == '\n' {
			t.at = after + 1 + span(t.s[after+1:], " \t\n\x0B\f\r")
			return ""
		}
	}
	t.at += 2
	switch next {
	case 'b', 't', 'n', 'f', 'r', 'e', '\\':
		return "x"
	case '"':
		return `"`
	}
	digits, ok := tomlHex[next]
	if !ok || t.at+digits > len(t.s) || span(t.s[t.at:t.at+digits], "0123456789abcdefABCDEF") < digits {
		t.fail("a valid escape")
	}
	var code rune
	for _, c := range t.s[t.at : t.at+digits] {
		code = code<<4 | rune(strings.IndexRune("0123456789abcdef", c|0x20))
	}
	t.at += digits
	if !utf8.ValidRune(code) {
		return ""
	}
	return string(code)
}

// skip passes whitespace and comments; newlines too when lines.
func (t *tomlBounds) skip(lines bool) {
	space := " \t"
	if lines {
		space = " \t\n"
	}
	for {
		start := t.at
		t.at += span(t.s[t.at:], space)
		if t.peek(0) == '#' {
			t.at += cspan(t.s[t.at:], "\n")
		}
		if t.at == start {
			return
		}
	}
}

func (t *tomlBounds) expect(token string) {
	t.skip(false)
	if !strings.HasPrefix(t.s[t.at:], token) {
		t.fail(`"` + token + `"`)
	}
	t.at += len(token)
}

// nest: real lockfiles nest a few levels; 100,000 brackets would exhaust memory before failing.
func (t *tomlBounds) nest() {
	if t.depth++; t.depth > 128 {
		t.fail("no nesting deeper than 128")
	}
	t.collect(1)
}

func (t *tomlBounds) collect(n int) {
	if t.collections += n; t.collections > maxCollections {
		panic(tomlStop{tooManyCollections(t.file)})
	}
}

func (t *tomlBounds) fail(expected string) {
	line := strings.Count(t.s[:min(t.at, len(t.s))], "\n") + 1
	panic(tomlStop{invalid("%s is not valid TOML: expected %s on line %d", t.file, expected, line)})
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
