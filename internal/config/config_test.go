package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLoad(t *testing.T) {
	root := t.TempDir()
	if f, err := Load(root); err != nil || !reflect.DeepEqual(f, File{}) {
		t.Fatalf("a missing file is an empty config, got %+v, %v", f, err)
	}

	writeConfig(t, root, "project: acme/shop\nignore: [examples, docs]\nfailOn: high\n")
	f, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if want := (File{"acme/shop", []string{"examples", "docs"}, "high"}); !reflect.DeepEqual(f, want) {
		t.Fatalf("got %+v, want %+v", f, want)
	}

	writeConfig(t, root, "fail_on: high\n")
	if _, err := Load(root); err == nil {
		t.Fatal("unknown keys are an error, so typos don't go unnoticed")
	}
}

func writeConfig(t *testing.T, root, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, FileName), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A config that links out of the scanned directory is refused, never read: its content would end up in the project
// name, or (cut short) in the error.
func TestALinkOutOfTheRootIsRefused(t *testing.T) {
	outside := t.TempDir()
	writeConfig(t, outside, "project: ghp_secret\n")
	root := t.TempDir()
	if err := os.Symlink(filepath.Join(outside, FileName), filepath.Join(root, FileName)); err != nil {
		t.Fatal(err)
	}
	if f, err := Load(root); err == nil || f.Project != "" {
		t.Fatalf("got %+v, %v", f, err)
	}
}
