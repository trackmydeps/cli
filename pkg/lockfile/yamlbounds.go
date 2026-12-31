package lockfile

import (
	"math"
	"regexp"
	"strconv"
	"strings"
)

// The engine's Data::assertYamlBounds(): what a YAML lockfile may hold before its parser reads it. The limits were
// measured on the engine's parser (Symfony's), which copies a nested block once per level above it; the CLI refuses
// the same files so both read the same ones.
const (
	// maxYAMLIndent: columns a line may be indented, block scalar text aside. Real lockfiles use at most 14.
	maxYAMLIndent = 16
	// maxYAMLTextIndent: columns a block scalar's text may be indented (pnpm writes a "deprecated" message as is).
	maxYAMLTextIndent = 64
	// maxYAMLLines: lines, and entries of flow collections, a YAML lockfile may have. The largest real ones have about
	// 50,000.
	maxYAMLLines = 300_000
	// maxYAMLFlowBytes: bytes a flow collection ("{...}" or "[...]", to the end of the line it closes on) may span.
	maxYAMLFlowBytes = 65_536
	// maxYAMLNestedBytes: bytes of the lines, each counted once per level it is nested under (plus 16 a line).
	maxYAMLNestedBytes = 40_000_000
)

var (
	yamlTextTooDeep = regexp.MustCompile(`(?m)^ {` + strconv.Itoa(maxYAMLTextIndent+1) + `}`)
	yamlFlowTooDeep = regexp.MustCompile(`\n {` + strconv.Itoa(maxYAMLIndent+1) + `}`)
	yamlBlockHeader = regexp.MustCompile(`^[|>](?:([1-9])[-+]?|[-+]([1-9])?)?(?:[ \t]+#.*)?$`)
)

// assertYAMLBounds checks the whole stream, every document, before any is parsed (line ends already "\n").
func assertYAMLBounds(content, file string) error {
	lines := strings.Count(content, "\n")
	if lines > maxYAMLLines {
		return invalid("%s has more than %s lines, the most the scanner reads in a YAML lockfile.", file, thousands(maxYAMLLines))
	}
	// Lines maxYAMLIndent columns, in assertYAMLFlows(); block scalar text, which the engine's parser doesn't nest, more.
	if err := assertYAMLFlows(content, file, lines); err != nil {
		return err
	}
	if at := yamlTextTooDeep.FindStringIndex(content); at != nil {
		return yamlTooDeep(content, at[0], file, maxYAMLTextIndent)
	}
	return nil
}

// assertYAMLFlows is the engine's Data::assertYamlFlows(), statement by statement: refuses a flow collection past
// maxYAMLFlowBytes, text the check can't follow over lines (a quoted scalar, a plain one continued on deeper lines, an
// indented first line), anchors, aliases and tags outside collections, anchors and aliases inside them, "- - " on one line, and more than maxYAMLNestedBytes of
// nested lines. Flow entries ("{", "[", ",") count with the lines toward maxYAMLLines. Offsets are bytes; -1 is PHP's
// null.
func assertYAMLFlows(content, file string, entries int) error {
	length := len(content)
	plain := -1       // a plain scalar ended the last line: lines deeper than this column are its text
	first := true     // no content line yet in this document
	block := -1       // a block scalar's header: the column its content must be deeper than
	blockIndent := -1 // its content's indentation, from its first line
	// Nesting as the engine's parser makes it: the nodes ("- " entries, keys) lines are nested under, as column << 1
	// | 1 for a key. A "- " at a key's column is nested under it (an unindented sequence).
	var levels []int
	nested, textLevels := 0, 0
	for line, next := 0, 0; line < length; line = next {
		if nested > maxYAMLNestedBytes {
			return yamlNestedTooMuch(file, strings.Count(content[:line], "\n"))
		}
		end := strings.IndexByte(content[line:], '\n')
		if end < 0 {
			end = length
		} else {
			end += line
		}
		next = end + 1
		at := line + span(content[line:end], " ")
		if block >= 0 {
			// Lines of a block scalar are text: blank ones, then those as deep as its first.
			indent := at - line
			if at == end {
				nested += textLevels * (end - line + 16)
				continue
			}
			if blockIndent < 0 {
				blockIndent = math.MaxInt
				if indent > block {
					blockIndent = indent
				}
			}
			if indent >= blockIndent {
				nested += textLevels * (end - line + 16)
				continue
			}
			block, blockIndent = -1, -1
		}
		if at-line > maxYAMLIndent {
			return yamlTooDeep(content, at, file, maxYAMLIndent)
		}
		if at == end || content[at] == '#' {
			nested += len(levels) * (end - line + 16)
			continue
		}
		if plain >= 0 && at-line > plain {
			return yamlUnread(content, at, file, "a plain scalar going on over several lines")
		}
		plain = -1
		node := at - line
		marker := -1
		dash := content[at] == '-' && (at+1 == end || content[at+1] == ' ' || content[at+1] == '\t')
		for len(levels) > 0 {
			top := levels[len(levels)-1]
			if top>>1 < node || top>>1 == node && dash && top&1 == 1 {
				break
			}
			levels = levels[:len(levels)-1]
		}
		if at == line && strings.HasPrefix(content[line:end], "---") && (end-line == 3 || content[line+3] == ' ' || content[line+3] == '\t') {
			levels = levels[:0]
			at += 3 + span(content[at+3:end], " \t") // a document marker, content may follow it
			marker = at
			first = at == end
		} else if first {
			// The engine's parser joins the lines of a document not starting at column 0 into one inline value.
			if at > line {
				return yamlUnread(content, at, file, "an indented first line")
			}
			first = false
		}
		depth := len(levels)
		nested += depth * (end - line + 16)
		dashed := false // the last node on this line is a "- "
	tokens:
		for {
			if at += span(content[at:end], " \t"); at >= end {
				break
			}
			char := content[at]
			column := at - line
			switch {
			case char == '{' || char == '[':
				closed, err := yamlFlowEnd(content, at, file, &entries)
				if err != nil {
					return err
				}
				if closed < 0 {
					return yamlUnread(content, at, file, "a flow collection that is never closed")
				}
				// Where the engine's parser reads a whole line as one inline value, it reads on past the collection.
				after := strings.IndexByte(content[closed:], '\n')
				if after < 0 {
					after = length
				} else {
					after += closed
				}
				if after-at > maxYAMLFlowBytes {
					return yamlFlowTooLarge(content, at, file)
				}
				if m := yamlFlowTooDeep.FindStringIndex(content[at:after]); m != nil {
					return yamlTooDeep(content, at+m[0]+1, file, maxYAMLIndent)
				}
				nested += depth * (after - end + 16*strings.Count(content[end:after], "\n"))
				next = after + 1
				break tokens
			case char == '-' && (at+1 == end || content[at+1] == ' ' || content[at+1] == '\t'):
				// "- - a": a sequence in a sequence on one line, a level each that maxYAMLNestedBytes doesn't count.
				if dashed {
					return yamlUnread(content, at, file, `a sequence nested on one line ("- - ")`)
				}
				dashed = true
				node = column
				levels = append(levels, column<<1)
				at++
			case char == '?' && (at+1 == end || content[at+1] == ' ' || content[at+1] == '\t'):
				// The engine's parser refuses an explicit key ("Complex mappings are not supported"); yaml.v3 reads one,
				// anchors and aliases in it too.
				return yamlUnread(content, at, file, `a complex mapping key ("? ")`)
			case char == '&' || char == '!' || char == '*':
				// An anchor, a tag or an alias where a value starts, else a key's text: the engine's parser reads them all.
				return yamlUnread(content, at, file, anchorOrAlias(char))
			case char == '"' || char == '\'':
				if at = yamlQuoteEnd(content, at, end); at < 0 {
					return yamlUnread(content, column+line, file, "a quoted scalar going on over several lines")
				}
				at += span(content[at:end], " \t")
				if at == end || content[at] != ':' || !yamlSeparates(content, at+1, end) {
					break tokens // a value
				}
				node = column
				levels = append(levels, column<<1|1)
				dashed = false
				at++
			case char == '|' || char == '>':
				// The engine's parser drops a header right after "---". An indentation indicator ("|2-") sets the
				// text's column from the key's or the "-"'s.
				h := yamlBlockHeader.FindStringSubmatch(content[at:end])
				if h == nil {
					return yamlUnread(content, at, file, "a block scalar header it does not read")
				}
				if at != marker {
					textLevels = len(levels)
					block = node
					blockIndent = -1
					if digit, _ := strconv.Atoi(h[1] + h[2]); digit > 0 {
						blockIndent = node + digit
					}
				}
				break tokens
			case char == '#':
				break tokens
			default:
				key := yamlKeyEnd(content, at, end)
				if key < 0 {
					plain = node
					break tokens
				}
				node = column
				levels = append(levels, column<<1|1)
				dashed = false
				at = key
			}
		}
	}
	if nested > maxYAMLNestedBytes {
		return yamlNestedTooMuch(file, strings.Count(content, "\n"))
	}
	return nil
}

// yamlFlowEnd is the offset of the bracket closing the flow collection at start, -1 where the engine's parser fails
// (a wrong bracket, no end). Tokens are read like its lexer, so the collection ends where its does.
func yamlFlowEnd(content string, start int, file string, entries *int) (int, error) {
	length := len(content)
	var closers []byte
	at := start
	for {
		if at += span(content[at:], " \t\n"); at >= length {
			return -1, nil
		}
		if at-start >= maxYAMLFlowBytes {
			return 0, yamlFlowTooLarge(content, start, file)
		}
		switch char := content[at]; char {
		case '{', '[':
			closers = append(closers, char+2) // "{" + 2 is "}", "[" + 2 is "]"
			if err := yamlEntry(entries, file); err != nil {
				return 0, err
			}
			at++
		case '}', ']':
			if len(closers) == 0 || closers[len(closers)-1] != char {
				return -1, nil
			}
			if closers = closers[:len(closers)-1]; len(closers) == 0 {
				return at, nil
			}
			at++
		case '"', '\'':
			if at = yamlQuoteEnd(content, at, length); at < 0 {
				return -1, nil
			}
		case ',':
			if err := yamlEntry(entries, file); err != nil {
				return 0, err
			}
			at++
		case '#':
			at += cspan(content[at:], "\n")
		case '&', '*':
			// Lockfiles write none: an alias of a 60 KB scalar 19,000 times in a 1.1 MB file is 1.1 GB parsed.
			return 0, yamlUnread(content, at, file, anchorOrAlias(char))
		case ':':
			// An indicator only before a space, a line's end or a flow indicator; else text ("https://h:*p@x"), as in the
			// engine's parser.
			if at+1 == length || strings.IndexByte(" \t\n,[]{}", content[at+1]) >= 0 {
				at++
				break
			}
			at++
			fallthrough
		default:
			// A plain scalar, to a flow indicator, its line's end or a comment (" #").
			for at += cspan(content[at:], ",:[]{}#\n"); at < length && content[at] == '#' && content[at-1] != ' ' && content[at-1] != '\t'; {
				at++
				at += cspan(content[at:], ",:[]{}#\n")
			}
		}
	}
}

// yamlQuoteEnd is the offset after a quoted scalar starting at start and ending before end ("\" escapes in double
// quotes, "”" in single ones), or -1.
func yamlQuoteEnd(content string, start, end int) int {
	quote := content[start]
	stops := "'"
	if quote == '"' {
		stops = `"\`
	}
	for at := start + 1; at < end; at += 2 {
		i := strings.IndexAny(content[at:end], stops)
		if i < 0 {
			return -1
		}
		if at += i; content[at] == quote && (quote != '\'' || at+1 == end || content[at+1] != '\'') {
			return at + 1
		}
	}
	return -1
}

// yamlKeyEnd is the offset after a plain key's ":" (followed by a space, a tab or the line's end; the key may hold a
// " #"), or -1 for a plain scalar.
func yamlKeyEnd(content string, at, end int) int {
	for at++; at < end; { // a key has a character
		i := strings.IndexByte(content[at:end], ':')
		if i < 0 {
			return -1
		}
		if at += i + 1; yamlSeparates(content, at, end) {
			return at
		}
	}
	return -1
}

func yamlSeparates(content string, at, end int) bool {
	return at == end || content[at] == ' ' || content[at] == '\t'
}

func yamlEntry(entries *int, file string) error {
	if *entries++; *entries > maxYAMLLines {
		return invalid("%s has more than %s lines and flow collection entries, the most the scanner reads in a YAML lockfile.", file, thousands(maxYAMLLines))
	}
	return nil
}

func yamlTooDeep(content string, at int, file string, columns int) error {
	return invalid("%s is indented deeper than %d columns on line %d.", file, columns, strings.Count(content[:at], "\n")+1)
}

func yamlFlowTooLarge(content string, start int, file string) error {
	return invalid("%s has a flow collection of more than %s bytes on line %d.", file, thousands(maxYAMLFlowBytes), strings.Count(content[:start], "\n")+1)
}

func yamlUnread(content string, at int, file, what string) error {
	return invalid("%s has %s on line %d, which no lockfile writes.", file, what, strings.Count(content[:at], "\n")+1)
}

func yamlNestedTooMuch(file string, line int) error {
	return invalid("%s nests more than %d MB of lines by line %d (each counted once per level it is nested under), the most the scanner reads in a YAML lockfile.", file, maxYAMLNestedBytes/1_000_000, line)
}

// span is PHP's strspn: the length of the prefix made of chars.
func span(s, chars string) int {
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(chars, s[i]) < 0 {
			return i
		}
	}
	return len(s)
}

// cspan is PHP's strcspn: the length of the prefix without any of chars.
func cspan(s, chars string) int {
	if i := strings.IndexAny(s, chars); i >= 0 {
		return i
	}
	return len(s)
}

// thousands is PHP's number_format() of an integer: "300,000".
func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// anchorOrAlias names a refused "&", "!" or "*" like the engine.
func anchorOrAlias(char byte) string {
	if char == '*' {
		return "an alias"
	}
	return "an anchor or a tag"
}
