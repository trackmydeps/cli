// Package config reads the agent's settings: flags beat .cvemonitor.yml, which beats the defaults.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"

	"github.com/trackmydeps/cli/internal/yaml"
)

// FileName is the optional config file in the scanned directory.
const FileName = ".cvemonitor.yml"

// Priorities from the most to the least urgent; "none" never fails the build.
var Priorities = []string{"critical", "high", "medium", "low"}

// File is .cvemonitor.yml.
type File struct {
	Project string   `yaml:"project"`
	Ignore  []string `yaml:"ignore"`
	FailOn  string   `yaml:"failOn"`
}

// maxBytes is far more than the three settings need.
const maxBytes = 64 << 10

var line = regexp.MustCompile(`line \d+`)

// Load reads root/.cvemonitor.yml; a missing file is an empty config, unknown keys are an error, and so is a
// link (the content of the file it names could end up in the project name).
func Load(root string) (File, error) {
	var f File
	content, err := readInRoot(root, FileName)
	if errors.Is(err, fs.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return f, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(content))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		// Never the parser's message, which quotes the file.
		where := ""
		if m := line.FindString(err.Error()); m != "" {
			where = " (" + m + ")"
		}
		return File{}, fmt.Errorf("%s isn't valid%s: it is YAML with the keys project, ignore (a list of paths) and failOn", FileName, where)
	}
	return f, nil
}

func readInRoot(root, name string) ([]byte, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	if info, err := r.Lstat(name); err != nil {
		return nil, err
	} else if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, fmt.Errorf("%s must be a regular file of at most %d KB, not a link", name, maxBytes>>10)
	}
	file, err := r.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	return io.ReadAll(io.LimitReader(file, maxBytes))
}

// ValidFailOn reports whether s is a priority or "none".
func ValidFailOn(s string) bool {
	if s == "none" {
		return true
	}
	for _, p := range Priorities {
		if p == s {
			return true
		}
	}
	return false
}

// Rank is the position of a priority in Priorities (0 = critical). One this version doesn't know (a newer server's)
// ranks like critical: it must never pass a build unseen.
func Rank(priority string) int {
	for i, p := range Priorities {
		if p == priority {
			return i
		}
	}
	return 0
}
