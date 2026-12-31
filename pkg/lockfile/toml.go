package lockfile

import (
	"fmt"
	"sort"
	"time"

	"github.com/BurntSushi/toml"
)

// decodeTOML decodes into the generic tree. Tables get sorted keys: TOML maps lose their order here, and no parser
// output depends on it (packages come from [[package]] arrays, which keep theirs).
func decodeTOML(content []byte, file string) (any, error) {
	if err := assertTOMLBounds(content, file); err != nil {
		return nil, err
	}
	var v map[string]any
	if _, err := toml.Decode(string(content), &v); err != nil {
		return nil, invalid("%s is not valid TOML: %v", file, err)
	}
	return tomlValue(v), nil
}

func tomlValue(v any) any {
	switch v := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		o := newObject()
		for _, k := range keys {
			o.set(k, tomlValue(v[k]))
		}
		return o
	case []map[string]any:
		list := make([]any, 0, len(v))
		for _, item := range v {
			list = append(list, tomlValue(item))
		}
		return list
	case []any:
		list := make([]any, 0, len(v))
		for _, item := range v {
			list = append(list, tomlValue(item))
		}
		return list
	case time.Time:
		return v.Format(time.RFC3339Nano)
	case string, int64, float64, bool:
		return v
	}
	return fmt.Sprint(v) // local dates and times: their text
}
