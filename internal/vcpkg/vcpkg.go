// Package vcpkg reads a vcpkg manifest's direct dependencies as packages of the Native ecosystem. It matches the web
// app's App\Scan\VcpkgDeps byte for byte (cases in testdata, copied from cve-monitor/web/backend/tests/Fixtures/vcpkg).
//
// vcpkg.json rarely names a version: an override pins one exactly ("1.3.1"), "version>=" sets a minimum (">=1.3.1"),
// the rest comes from the registry's baseline, a commit of microsoft/vcpkg (builtin-baseline, or the default
// registry's baseline in vcpkg-configuration.json). Such packages carry that Baseline: the server resolves them.
// Without a baseline, or from another registry, they are sent with an UncheckedReason, never clean.
//
// The project's own features add dependencies too: its default-features are installed unless the build turns them
// off, and any other one when the build asks for it (VCPKG_MANIFEST_FEATURES), which the manifest doesn't say. So every
// feature's dependencies are read like the top-level ones, after them, in the file's order: a finding may come from a
// feature a build leaves off, but none is missed. A feature's dependency on the project itself is no port.
package vcpkg

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Manifest and Configuration are the file names.
const (
	Manifest      = "vcpkg.json"
	Configuration = "vcpkg-configuration.json"
)

// Package is one direct dependency.
type Package struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	IsDev           bool   `json:"isDev"`
	IsDirect        bool   `json:"isDirect"`
	Baseline        string `json:"baseline,omitempty"`
	UncheckedReason string `json:"uncheckedReason,omitempty"`
}

const (
	reasonNoBaseline = "vcpkg-no-baseline"
	reasonRegistry   = "vcpkg-registry"
	reasonMalformed  = "vcpkg-malformed"
)

var (
	// The registry whose baseline the server reads (the builtin one is this repository too).
	microsoft = regexp.MustCompile(`(?i)^(?:https://|git@)github\.com[/:]microsoft/vcpkg(?:\.git)?/?$`)
	commit    = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

type object = map[string]any

// Packages reads a vcpkg.json and its vcpkg-configuration.json (nil when there is none).
func Packages(manifest, configuration []byte) []Package {
	malformed := []Package{{Name: Manifest, IsDirect: true, UncheckedReason: reasonMalformed}}
	vcpkg, ok := decode(manifest)
	dependencies, okDependencies := list(vcpkg["dependencies"])
	overrideList, okOverrides := list(vcpkg["overrides"])
	if !ok || !okDependencies || !okOverrides {
		return malformed
	}
	more, ok := featureDependencies(manifest, vcpkg["features"])
	if !ok {
		return malformed
	}
	dependencies = append(dependencies, more...)
	self, hasSelf := vcpkg["name"].(string)
	self = asciiLower(self)
	var config object
	if configuration == nil {
		config, _ = vcpkg["vcpkg-configuration"].(object)
	} else {
		config, _ = decode(configuration)
	}

	// The default registry: builtin (builtin-baseline) unless the configuration names one.
	baseline, _ := vcpkg["builtin-baseline"].(string)
	foreign := false
	if raw, ok := config["default-registry"]; ok {
		def, _ := raw.(object)
		repository, isString := def["repository"].(string)
		isMicrosoft := def["kind"] == "builtin" || def["kind"] == "git" && isString && microsoft.MatchString(repository)
		baseline = ""
		if s, ok := def["baseline"].(string); ok && isMicrosoft {
			baseline = s
		}
		foreign = !isMicrosoft
	}
	if baseline = asciiLower(baseline); !commit.MatchString(baseline) {
		baseline = ""
	}
	// Packages other registries serve ("beicode", "beison*"): their versions aren't in microsoft/vcpkg's baseline.
	var patterns []string
	for _, registry := range values(config["registries"]) {
		r, _ := registry.(object)
		for _, pattern := range values(r["packages"]) {
			if s, ok := pattern.(string); ok {
				patterns = append(patterns, asciiLower(s))
			}
		}
	}

	overrides := map[string]string{}
	for _, o := range overrideList {
		override, _ := o.(object)
		name, ok := override["name"].(string)
		if !ok {
			continue
		}
		for _, key := range []string{"version", "version-semver", "version-date", "version-string"} {
			if v, ok := override[key].(string); ok {
				overrides[asciiLower(name)] = WithoutPortVersion(v)
			}
		}
	}

	packages := []Package{}
	seen := map[string]bool{}
	for _, dependency := range dependencies {
		d, _ := dependency.(object)
		name, ok := dependency.(string)
		if !ok {
			if name, ok = d["name"].(string); !ok {
				continue
			}
		}
		name = asciiLower(name)
		if hasSelf && name == self {
			continue // a feature turning on another feature of the project
		}
		p := Package{Name: name, IsDev: d["host"] == true, IsDirect: true} // host: a build tool (pkgconf, cmake)
		if minimum, ok := d["version>="].(string); ok {
			p.Version = ">=" + WithoutPortVersion(minimum)
		}
		if v, ok := overrides[name]; ok {
			p.Version = v
		} else {
			switch {
			case foreign || other(patterns, name):
				p.UncheckedReason = reasonRegistry
			case baseline == "":
				p.UncheckedReason = reasonNoBaseline
			default:
				p.Baseline = baseline
			}
		}
		if !seen[name] {
			seen[name] = true
			packages = append(packages, p)
		}
	}
	return packages
}

// featureDependencies are the dependencies of every feature, in the file's order (a decoded map has none). features is
// an object, or null, missing or an empty array (PHP's []); each feature's dependencies a list, like the top-level ones.
func featureDependencies(manifest []byte, features any) ([]any, bool) {
	switch f := features.(type) {
	case nil:
		return nil, true
	case []any:
		return nil, len(f) == 0
	case object:
		var top map[string]json.RawMessage
		if json.Unmarshal(manifest, &top) != nil {
			return nil, false
		}
		names := keys(top["features"])
		if phpList(names) {
			return nil, false // PHP decodes an object keyed "0", "1", ... to a list
		}
		var out []any
		for _, name := range names {
			feature := f[name]
			if _, isList := feature.([]any); isList {
				continue // PHP: no "dependencies" key in a list
			}
			featureObject, isObject := feature.(object)
			if !isObject {
				return nil, false
			}
			dependencies, ok := list(featureObject["dependencies"])
			if !ok {
				return nil, false
			}
			out = append(out, dependencies...)
		}
		return out, true
	}
	return nil, false
}

// phpList: object keys PHP's array_is_list() takes for a list ("0", "1", ... in order, PHP's integer keys).
func phpList(names []string) bool {
	for i, name := range names {
		if name != strconv.Itoa(i) {
			return false
		}
	}
	return len(names) > 0
}

// keys are a JSON object's keys in order of first appearance (a repeated key keeps its first place, as in PHP).
func keys(raw json.RawMessage) []string {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if t, err := decoder.Token(); err != nil || t != json.Delim('{') {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for decoder.More() {
		t, err := decoder.Token()
		key, isKey := t.(string)
		var value json.RawMessage
		if err != nil || !isKey || decoder.Decode(&value) != nil {
			return out
		}
		if !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	return out
}

// WithoutPortVersion: "1.3.1#2" is port version 2 of zlib 1.3.1, a rebuild of the same upstream release.
func WithoutPortVersion(version string) string {
	if hash := strings.IndexByte(version, '#'); hash >= 0 {
		return version[:hash]
	}
	return version
}

func other(patterns []string, name string) bool {
	for _, p := range patterns {
		if p == name || strings.HasSuffix(p, "*") && strings.HasPrefix(name, p[:len(p)-1]) {
			return true
		}
	}
	return false
}

// decode reads JSON like PHP's json_decode + is_array: ok for an object or an array (an array has none of the keys,
// so it reads as an empty object).
func decode(content []byte) (object, bool) {
	var v any
	if !utf8.Valid(content) || json.Unmarshal(content, &v) != nil {
		return nil, false
	}
	switch v := v.(type) {
	case object:
		return v, true
	case []any:
		return object{}, true
	}
	return nil, false
}

// list is a value that must be a JSON array: null or missing is an empty one, so is an empty object (PHP decodes
// both to an empty array).
func list(v any) ([]any, bool) {
	switch v := v.(type) {
	case nil:
		return nil, true
	case []any:
		return v, true
	case object:
		return nil, len(v) == 0
	}
	return nil, false
}

// values is a JSON array's or object's values (PHP iterates both; their order doesn't matter here).
func values(v any) []any {
	switch v := v.(type) {
	case []any:
		return v
	case object:
		out := make([]any, 0, len(v))
		for _, x := range v {
			out = append(out, x)
		}
		return out
	}
	return nil
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}
