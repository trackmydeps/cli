//go:build !windows

package cli

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func fifo(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A pipe has no end to read to: it is reported, never waited for.
func TestPipesAreNotRead(t *testing.T) {
	url, _ := echoing(t)
	root := project(t)
	writeFile(t, root, "requirements.txt", "-r pipe.txt\n")
	for _, name := range []string{"pipe.txt", "yarn.lock", "package.json", ".git/HEAD", ".git/config"} {
		fifo(t, filepath.Join(root, name))
	}
	done := make(chan int, 1)
	go func() {
		code, _, _ := run(t, []string{"scan", root}, url)
		done <- code
	}()
	select {
	case code := <-done:
		if code != ExitUsage {
			t.Errorf("exit %d, want %d", code, ExitUsage)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the scan waits for a pipe")
	}
}
