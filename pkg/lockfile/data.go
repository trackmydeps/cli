package lockfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/trackmydeps/cli/internal/yaml"
)

// The parsers walk a generic tree decoded from JSON or YAML, the way the engine's PHP code walks decoded arrays:
// objects keep their key order (*object), lists are []any, scalars are string, int64, float64, bool or nil.

type object struct {
	keys   []string
	values map[string]any
}

func newObject() *object { return &object{values: map[string]any{}} }

// set keeps the first position of a duplicate key and the last value, like PHP arrays.
func (o *object) set(key string, value any) {
	if _, ok := o.values[key]; !ok {
		o.keys = append(o.keys, key)
	}
	o.values[key] = value
}

type entry struct {
	key   string
	value any
}

// entries iterates an object or a list (keys "0", "1", ...); anything else is empty.
func entries(v any) []entry {
	switch v := v.(type) {
	case *object:
		out := make([]entry, 0, len(v.keys))
		for _, k := range v.keys {
			out = append(out, entry{k, v.values[k]})
		}
		return out
	case []any:
		out := make([]entry, 0, len(v))
		for i, item := range v {
			out = append(out, entry{strconv.Itoa(i), item})
		}
		return out
	}
	return nil
}

// get returns an object's value; missing keys, null values and non-objects give nil.
func get(v any, key string) any {
	if o, ok := v.(*object); ok {
		return o.values[key]
	}
	return nil
}

// str converts scalars like PHP's (string) cast; null, booleans and containers have no string form.
func str(v any) (string, bool) {
	switch v := v.(type) {
	case string:
		return v, true
	case int64:
		return strconv.FormatInt(v, 10), true
	case float64:
		return phpFloat(v), true
	}
	return "", false
}

func strOr(v any, fallback string) string {
	if s, ok := str(v); ok {
		return s
	}
	return fallback
}

// phpFloat formats a float like PHP's (string) cast (precision 14): 1.10 => "1.1", 6.0 => "6", 1e25 => "1.0E+25".
func phpFloat(f float64) string {
	switch {
	case math.IsInf(f, 1):
		return "INF"
	case math.IsInf(f, -1):
		return "-INF"
	case math.IsNaN(f):
		return "NAN"
	}
	s := strconv.FormatFloat(f, 'G', 14, 64)
	mantissa, exponent, found := strings.Cut(s, "E")
	if !found {
		return s
	}
	if !strings.Contains(mantissa, ".") {
		mantissa += ".0"
	}
	sign := exponent[:1]
	digits := strings.TrimLeft(exponent[1:], "0")
	return mantissa + "E" + sign + digits
}

// dependencies returns the names (and specs) of the given manifest sections, later sections overriding earlier ones.
func dependencies(manifest any, sections ...string) map[string]string {
	out := map[string]string{}
	for _, section := range sections {
		for _, e := range entries(get(manifest, section)) {
			out[e.key] = strOr(e.value, "")
		}
	}
	return out
}

// withoutBOM drops a UTF-8 byte order mark (Windows editors write one).
func withoutBOM(content []byte) []byte {
	return bytes.TrimPrefix(content, []byte("\xEF\xBB\xBF"))
}

func decodeJSON(content []byte, file string) (any, error) {
	if err := assertJSONBounds(content, file); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(content))
	dec.UseNumber()
	v, err := jsonValue(dec, 0)
	if err == nil {
		if _, err2 := dec.Token(); !errors.Is(err2, io.EOF) {
			err = errors.New("syntax error after the top-level value")
		}
	}
	if err != nil {
		return nil, invalid("%s is not valid JSON: %v", file, err)
	}
	switch v.(type) {
	case *object, []any:
		return v, nil
	}
	return nil, invalid("%s is not a JSON object.", file)
}

// jsonValue reads one value; depth is the collections it is in (PHP's json_decode() reads 511).
func jsonValue(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		if depth++; depth >= maxJSONDepth {
			return nil, errors.New("maximum stack depth exceeded")
		}
		switch t {
		case '{':
			o := newObject()
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return nil, err
				}
				v, err := jsonValue(dec, depth)
				if err != nil {
					return nil, err
				}
				o.set(k.(string), v)
			}
			_, err := dec.Token()
			return o, err
		case '[':
			list := []any{}
			for dec.More() {
				v, err := jsonValue(dec, depth)
				if err != nil {
					return nil, err
				}
				list = append(list, v)
			}
			_, err := dec.Token()
			return list, err
		}
		return nil, errors.New("unexpected " + t.String())
	case json.Number:
		return jsonNumber(t), nil
	default:
		return t, nil // string, bool or nil
	}
}

// jsonNumber decodes like PHP's json_decode: integers that fit stay integers, everything else is a float.
func jsonNumber(n json.Number) any {
	if i, err := strconv.ParseInt(string(n), 10, 64); err == nil {
		return i
	}
	f, _ := strconv.ParseFloat(string(n), 64)
	return f
}

// maxYAMLDocuments: pnpm writes at most two, a boot document, then the project's.
const maxYAMLDocuments = 2

var (
	// What comes before the first marker and is no document: blank lines, comments and one %YAML directive.
	yamlPrefix = regexp.MustCompile(`^(?:[ \t]*(?:#[^\n]*)?\n)*(?:%YAML[: ][0-9.]+[^\n]*\n(?:[ \t]*(?:#[^\n]*)?\n)*)?$`)
	// A last marker with nothing after it but comments.
	yamlEmptyLast = regexp.MustCompile(`^---[ \t]*(?:#[^\n]*)?(?:\n[ \t]*(?:#[^\n]*)?)*$`)
)

// decodeYAML reads one YAML document, a map; a file with more is refused (the engine's Data::yaml()).
func decodeYAML(content []byte, file string) (any, error) {
	text, err := yamlLines(content, file)
	if err != nil {
		return nil, err
	}
	return yamlDocument(text, file, 0)
}

// decodeYAMLDocuments reads every document of a YAML stream, at most maxYAMLDocuments, each a map (the engine's
// Data::yamlDocuments()). The stream is cut at its document markers: a line starting with "---" and then a space, a
// tab or its end. YAML forbids that line inside any scalar, so a "---" in a block scalar is indented and never cuts, and
// a quoted scalar cut in two fails to parse.
func decodeYAMLDocuments(content []byte, file string) ([]any, error) {
	text, err := yamlLines(content, file)
	if err != nil {
		return nil, err
	}
	// At most a prefix, maxYAMLDocuments documents and an empty last one; one piece more is enough to refuse.
	pieces := yamlSplit(text, maxYAMLDocuments+3)
	offset := 0 // the lines before a piece
	if len(pieces) > 1 && yamlPrefix.MatchString(pieces[0]) {
		offset = strings.Count(pieces[0], "\n")
		pieces = pieces[1:]
	}
	// pnpm writes its boot document with an empty project document after it until there is a project lockfile. Any
	// other empty document is refused as no map.
	if len(pieces) > 1 && yamlEmptyLast.MatchString(pieces[len(pieces)-1]) {
		pieces = pieces[:len(pieces)-1]
	}
	if len(pieces) > maxYAMLDocuments {
		return nil, invalid("%s has more than %d YAML documents.", file, maxYAMLDocuments)
	}
	documents := make([]any, 0, len(pieces))
	for _, piece := range pieces {
		document, err := yamlDocument(piece, file, offset)
		if err != nil {
			return nil, err
		}
		documents = append(documents, document)
		offset += strings.Count(piece, "\n")
	}
	return documents, nil
}

// yamlLines: line ends as the engine's parser reads them ("\r\n" and a lone "\r" are "\n"), within assertYAMLBounds.
func yamlLines(content []byte, file string) (string, error) {
	text := strings.ReplaceAll(strings.ReplaceAll(string(content), "\r\n", "\n"), "\r", "\n")
	return text, assertYAMLBounds(text, file)
}

// yamlSplit is PHP's preg_split('/^(?=---(?:[ \t]|$))/m', text, limit): pieces starting at each marker line, the first
// one empty when the text starts with a marker.
func yamlSplit(text string, limit int) []string {
	var pieces []string
	start := 0
	for at := 0; at < len(text) && len(pieces) < limit-1; {
		if rest := text[at:]; strings.HasPrefix(rest, "---") && (len(rest) == 3 || rest[3] == ' ' || rest[3] == '\t' || rest[3] == '\n') {
			pieces = append(pieces, text[start:at])
			start = at
		}
		next := strings.IndexByte(text[at:], '\n')
		if next < 0 {
			break
		}
		at += next + 1
	}
	return append(pieces, text[start:])
}

// yamlDocument decodes one document, a map; a second document in it is refused like the engine's parser does. offset
// is the number of lines before it in the file: errors name the file's lines, like the engine's.
func yamlDocument(text, file string, offset int) (any, error) {
	decoder := yaml.NewDecoder(strings.NewReader(text))
	var doc yaml.Node
	if err := decoder.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return nil, invalid("%s is not valid YAML: %s", file, yamlLibraryLine(err, offset))
	}
	var more yaml.Node
	if err := decoder.Decode(&more); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("multiple documents are not supported")
		}
		return nil, invalid("%s is not valid YAML: %s", file, yamlLibraryLine(err, offset))
	}
	var v any
	if len(doc.Content) > 0 {
		var err error
		if v, err = (yamlReader{offset}).value(doc.Content[0]); err != nil {
			if errors.Is(err, errYAMLUnreadable) {
				return nil, invalid("%s could not be read as YAML.", file)
			}
			return nil, invalid("%s is not valid YAML: %v", file, err)
		}
	}
	switch v.(type) {
	case *object, []any:
		return v, nil
	}
	return nil, invalid("%s is not a YAML map.", file)
}

var yamlLibraryError = regexp.MustCompile(`^yaml: line (\d+):`)

// yamlLibraryLine moves the line of the YAML library's own message ("yaml: line 4: ...") by offset.
func yamlLibraryLine(err error, offset int) string {
	message := err.Error()
	if m := yamlLibraryError.FindStringSubmatchIndex(message); m != nil {
		line, _ := strconv.Atoi(message[m[2]:m[3]])
		return message[:m[2]] + strconv.Itoa(line+offset) + message[m[3]:]
	}
	return message
}

// errYAMLUnreadable: what the engine's parser fails on with a PHP error, which the engine reports as a file it could not
// read as YAML (a flow mapping's merge key with a scalar).
var errYAMLUnreadable = errors.New("unreadable")

// yamlReader turns nodes into values; offset is added to every line it names.
type yamlReader struct{ offset int }

func (r yamlReader) value(n *yaml.Node) (any, error) {
	// yamlBounds() refuses anchors and aliases before yaml.v3 runs; what it misses (a tag before an anchor in a flow)
	// is refused here, never expanded.
	if n.Anchor != "" {
		return nil, fmt.Errorf("an anchor on line %d, which no lockfile writes", n.Line+r.offset)
	}
	switch n.Kind {
	case yaml.AliasNode:
		return nil, fmt.Errorf("an alias on line %d, which no lockfile writes", n.Line+r.offset)
	case yaml.MappingNode:
		o := newObject()
		flow := n.Style&yaml.FlowStyle != 0
		// After a merge key the mapping's later keys may repeat one, overwriting it (Symfony's allowOverwrite).
		overwrite := false
		for i := 0; i+1 < len(n.Content); i += 2 {
			key, err := r.key(n.Content[i], flow)
			if err != nil {
				return nil, err
			}
			v, err := r.value(n.Content[i+1])
			if err != nil {
				return nil, err
			}
			if key == "<<" {
				overwrite = true
				if err := r.merge(o, v, flow, n.Content[i].Line); err != nil {
					return nil, err
				}
				continue
			}
			// Like the engine's parser: a block mapping refuses a key twice, a flow mapping only over a value that
			// isn't null.
			if previous, seen := o.values[key]; seen && !overwrite && (!flow || previous != nil) {
				return nil, fmt.Errorf("duplicate key %q on line %d", key, n.Content[i].Line+r.offset)
			}
			o.set(key, v)
		}
		return o, nil
	case yaml.SequenceNode:
		list := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			v, err := r.value(c)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		return list, nil
	case yaml.ScalarNode:
		if yamlQuoted(n) {
			return n.Value, nil
		}
		return yamlScalar(n.Value), nil
	}
	return nil, nil
}

func yamlQuoted(n *yaml.Node) bool {
	quoted := n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0
	return quoted || n.Style&yaml.TaggedStyle != 0 && n.Tag == "!!str"
}

// key is a mapping key as the engine's parser reads it. A plain key in a block mapping is resolved and must be a string
// or an integer; one in a flow mapping stays as written ("0x1A") unless it resolves to something else than those.
func (r yamlReader) key(n *yaml.Node, flow bool) (string, error) {
	if n.Kind != yaml.ScalarNode || n.Anchor != "" {
		k, err := r.value(n)
		return strOr(k, ""), err
	}
	if yamlQuoted(n) {
		return n.Value, nil
	}
	switch k := yamlScalar(n.Value).(type) {
	case string:
		if flow && yamlInt.MatchString(n.Value) {
			return n.Value, nil // digits past int64: a flow key stays as written, like one within int64
		}
		return k, nil
	case int64:
		if flow {
			return n.Value, nil
		}
		return strconv.FormatInt(k, 10), nil
	case float64:
		if !flow {
			return "", fmt.Errorf("Numeric keys are not supported. Quote your evaluable mapping keys instead at line %d", n.Line+r.offset) //nolint:staticcheck // the engine's message
		}
	default: // true, false, null
		if !flow {
			return "", fmt.Errorf("Non-string keys are not supported. Quote your evaluable mapping keys instead at line %d", n.Line+r.offset) //nolint:staticcheck // the engine's message
		}
	}
	return "", fmt.Errorf("Implicit casting of incompatible mapping keys to strings is not supported. Quote your evaluable mapping keys instead at line %d", n.Line+r.offset) //nolint:staticcheck // the engine's message
}

// merge adds a merge key's value ("<<": a map, or a list of maps merged in turn) to o, keeping o's own keys (PHP's array
// union), as the engine's parser does. A block merge key whose map has a key 0 reads it as a list too (PHP's
// isset($parsed[0])). The engine refuses a scalar in a block mapping; in a flow mapping it fails on one (a PHP error,
// reported as a file it could not read).
func (r yamlReader) merge(o *object, v any, flow bool, line int) error {
	parsed, ok := phpArray(v)
	if !ok && flow {
		return errYAMLUnreadable
	}
	if !ok {
		return fmt.Errorf("YAML merge keys used with a scalar value instead of an array at line %d", line+r.offset)
	}
	_, isList := v.([]any)
	if flow && !isList || !flow && parsed.values["0"] == nil {
		union(o, parsed)
		return nil
	}
	for _, k := range parsed.keys {
		item, ok := phpArray(parsed.values[k])
		if !ok && flow {
			return errYAMLUnreadable
		}
		if !ok {
			return fmt.Errorf("Merge items must be arrays at line %d", line+r.offset) //nolint:staticcheck // the engine's message
		}
		union(o, item)
	}
	return nil
}

// phpArray is a map or a list as a PHP array (a list keyed "0", "1", ...); scalars and null are none.
func phpArray(v any) (*object, bool) {
	switch v := v.(type) {
	case *object:
		return v, true
	case []any:
		o := newObject()
		for i, item := range v {
			o.set(strconv.Itoa(i), item)
		}
		return o, true
	}
	return nil, false
}

// union adds the keys of from that o doesn't have (PHP's $o += $from).
func union(o, from *object) {
	for _, k := range from.keys {
		if _, ok := o.values[k]; !ok {
			o.set(k, from.values[k])
		}
	}
}

var (
	yamlInt   = regexp.MustCompile(`^[-+]?[0-9][0-9_]*$`)
	yamlFloat = regexp.MustCompile(`^[-+]?(\.[0-9]+|[0-9][0-9_]*(\.[0-9_]*)?)([eE][-+]?[0-9]+)?$`)
)

// yamlScalar resolves a plain scalar the way Symfony's YAML parser does for the cases lockfiles contain.
func yamlScalar(s string) any {
	lower := strings.ToLower(s)
	switch {
	case s == "" || s == "~" || lower == "null":
		return nil
	case lower == "true":
		return true
	case lower == "false":
		return false
	case len(s) > 1 && s[0] == '0' && s[1] >= '0' && s[1] <= '9':
		return s // "017": a string in YAML 1.2
	case strings.HasPrefix(lower, "0x"):
		if i, err := strconv.ParseInt(s[2:], 16, 64); err == nil {
			return i
		}
	case strings.HasPrefix(lower, "0o"):
		if i, err := strconv.ParseInt(s[2:], 8, 64); err == nil {
			return i
		}
	case yamlInt.MatchString(s):
		if i, err := strconv.ParseInt(strings.ReplaceAll(s, "_", ""), 10, 64); err == nil {
			return i
		}
		// Past int64 the engine's parser keeps the digits as a string, without a "+" or underscores, as a key too.
		return strings.ReplaceAll(strings.TrimPrefix(s, "+"), "_", "")
	case yamlFloat.MatchString(s):
		f, _ := strconv.ParseFloat(strings.ReplaceAll(s, "_", ""), 64)
		return f
	case lower == ".inf" || lower == "+.inf":
		return math.Inf(1)
	case lower == "-.inf":
		return math.Inf(-1)
	case lower == ".nan":
		return math.NaN()
	}
	return s
}

// phpInt is PHP's (int) cast of a string: the leading number, truncated; 0 when there is none.
func phpInt(s string) int64 {
	m := regexp.MustCompile(`^[ \t\n\r\v\f]*[-+]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][-+]?[0-9]+)?`).FindString(s)
	if m == "" {
		return 0
	}
	f, err := strconv.ParseFloat(strings.TrimLeft(m, " \t\n\r\v\f"), 64)
	if err != nil {
		return 0
	}
	return int64(f)
}
