package gitinfo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalizeRemoteDropsCredentials(t *testing.T) {
	for remote, want := range map[string]string{
		"https://gitlab-ci-token:glcbt-secret@gitlab.example.com/acme/shop.git": "gitlab.example.com/acme/shop",
		"https://x-access-token:ghs_secret@github.com/acme/shop":                "github.com/acme/shop",
		"git@github.com:acme/shop.git":                                          "github.com/acme/shop",
		"ssh://git@GitLab.Example.com:2222/group/sub/repo.git/":                 "gitlab.example.com/group/sub/repo",
		"/srv/repos/shop.git":                                                   "",
		"":                                                                      "",
	} {
		got := NormalizeRemote(remote)
		if got != want {
			t.Errorf("NormalizeRemote(%q) = %q, want %q", remote, got, want)
		}
		if strings.Contains(got, "secret") {
			t.Errorf("credentials leaked: %q", got)
		}
	}
}

func TestReadFromGitDirectory(t *testing.T) {
	root := t.TempDir()
	write(t, root, ".git/HEAD", "ref: refs/heads/main\n")
	write(t, root, ".git/config", "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = https://token:secret@gitlab.example.com/acme/shop.git\n")
	write(t, root, ".git/packed-refs", "# pack-refs\nabc123 refs/heads/main\n")

	info := Read(root, func(string) string { return "" })
	if want := (Info{"gitlab.example.com/acme/shop", "main", "abc123"}); info != want {
		t.Fatalf("got %+v, want %+v", info, want)
	}

	write(t, root, ".git/refs/heads/main", "def456\n")
	if info := Read(root, func(string) string { return "" }); info.Commit != "def456" {
		t.Fatalf("loose refs win over packed-refs, got %q", info.Commit)
	}
}

func TestReadWorktreeAndCIVariables(t *testing.T) {
	root := t.TempDir()
	write(t, root, "main/.git/config", "[remote \"origin\"]\n\turl = git@github.com:acme/shop.git\n")
	write(t, root, "main/.git/worktrees/wt/HEAD", "0123abcd\n")
	write(t, root, "main/.git/worktrees/wt/commondir", "../..\n")
	write(t, root, "wt/.git", "gitdir: ../main/.git/worktrees/wt\n")

	info := Read(filepath.Join(root, "wt"), func(string) string { return "" })
	if want := (Info{"github.com/acme/shop", "", "0123abcd"}); info != want {
		t.Fatalf("got %+v, want %+v", info, want)
	}

	env := map[string]string{"CI_COMMIT_REF_NAME": "feature/x", "CI_COMMIT_SHA": "fff"}
	info = Read(filepath.Join(root, "wt"), func(k string) string { return env[k] })
	if info.Branch != "feature/x" || info.Commit != "fff" {
		t.Fatalf("CI variables win, got %+v", info)
	}
}

// HEAD and the ref it names are only read for a commit id: a HEAD replaced by another file, or a ref that leaves the
// git directory, never sends that file's content as the commit.
func TestOnlyACommitIDIsSent(t *testing.T) {
	root := t.TempDir()
	write(t, root, "secret", "ghp_secret\n")
	write(t, root, ".git/HEAD", "ref: refs/../../secret\n")
	if info := Read(root, func(string) string { return "" }); info.Commit != "" || info.Branch != "" {
		t.Fatalf("followed a ref out of .git: %+v", info)
	}
	write(t, root, ".git/HEAD", "ghp_secret\n")
	if info := Read(root, func(string) string { return "" }); info.Commit != "" {
		t.Fatalf("sent HEAD as the commit: %+v", info)
	}
}

func write(t *testing.T, root, name, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
