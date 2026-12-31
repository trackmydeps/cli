// Package gitinfo reads the project identity, branch and commit from CI variables or the .git directory.
// It never runs git: the agent's container image has no git binary.
package gitinfo

import (
	"bufio"
	"bytes"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/trackmydeps/cli/internal/redact"
)

// Info is what the agent reports about the checkout. Empty strings mean unknown.
type Info struct {
	Remote string // origin, normalized to host/group/repo
	Branch string
	Commit string
}

// Read inspects root/.git, then lets CI variables (getenv) override branch and commit.
func Read(root string, getenv func(string) string) Info {
	var info Info
	if gitDir, commonDir, ok := gitDirs(root); ok {
		info.Remote = NormalizeRemote(originURL(filepath.Join(commonDir, "config")))
		info.Branch, info.Commit = head(gitDir, commonDir)
	}
	for _, v := range [][2]string{{"GITHUB_HEAD_REF", "GITHUB_SHA"}, {"GITHUB_REF_NAME", "GITHUB_SHA"}, {"CI_COMMIT_REF_NAME", "CI_COMMIT_SHA"}} {
		if branch := getenv(v[0]); branch != "" {
			info.Branch = branch
			if commit := getenv(v[1]); commit != "" {
				info.Commit = commit
			}
			break
		}
	}
	return info
}

// Checkout returns the origin URL as configured (relative submodule URLs resolve against it) and the index file of
// the repository checked out at dir; ok is false without a readable index.
func Checkout(dir string) (origin string, index []byte, ok bool) {
	gitDir, commonDir, found := gitDirs(dir)
	if !found {
		return "", nil, false
	}
	index, err := readFile(filepath.Join(gitDir, "index"))
	if err != nil {
		return "", nil, false
	}
	return redact.Repository(originURL(filepath.Join(commonDir, "config"))), index, true
}

// maxFileBytes: an index of a million files is about 100 MB.
const maxFileBytes = 256 << 20

// readFile reads a regular file: a pipe would wait for a writer for ever.
func readFile(name string) ([]byte, error) {
	info, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxFileBytes {
		return nil, fs.ErrInvalid
	}
	return os.ReadFile(name)
}

// gitDirs finds the git directory and the common directory (they differ in worktrees).
func gitDirs(root string) (gitDir, commonDir string, ok bool) {
	gitDir = filepath.Join(root, ".git")
	st, err := os.Stat(gitDir)
	if err != nil {
		return "", "", false
	}
	if !st.IsDir() {
		// A worktree or submodule: ".git" is a file with "gitdir: <path>".
		content, err := readFile(gitDir)
		target, found := strings.CutPrefix(strings.TrimSpace(string(content)), "gitdir:")
		if err != nil || !found {
			return "", "", false
		}
		gitDir = resolve(root, strings.TrimSpace(target))
	}
	commonDir = gitDir
	if content, err := readFile(filepath.Join(gitDir, "commondir")); err == nil {
		commonDir = resolve(gitDir, strings.TrimSpace(string(content)))
	}
	return gitDir, commonDir, true
}

func resolve(base, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(base, p)
}

// originURL reads url = ... from the [remote "origin"] section of a git config file.
func originURL(configPath string) string {
	content, err := readFile(configPath)
	if err != nil {
		return ""
	}
	inOrigin := false
	scanner := bufio.NewScanner(bytes.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "[") {
			inOrigin = strings.ReplaceAll(line, " ", "") == `[remote"origin"]`
			continue
		}
		if key, value, found := strings.Cut(line, "="); inOrigin && found && strings.TrimSpace(key) == "url" {
			return strings.Trim(strings.TrimSpace(value), `"`)
		}
	}
	return ""
}

// commitID: a commit as HEAD, a ref or packed-refs name it. Anything else (HEAD or a ref replaced by another file)
// is never sent as the commit.
var commitID = regexp.MustCompile(`^[0-9a-f]{1,64}$`)

func sha(s string) string {
	if s = strings.TrimSpace(s); commitID.MatchString(s) {
		return s
	}
	return ""
}

// head returns the checked-out branch (empty when detached) and commit.
func head(gitDir, commonDir string) (branch, commit string) {
	content, err := readFile(filepath.Join(gitDir, "HEAD"))
	if err != nil {
		return "", ""
	}
	ref, isRef := strings.CutPrefix(strings.TrimSpace(string(content)), "ref:")
	if !isRef {
		return "", sha(string(content))
	}
	ref = strings.TrimSpace(ref)
	if !strings.HasPrefix(ref, "refs/") || !filepath.IsLocal(filepath.FromSlash(ref)) {
		return "", "" // "ref: ../../secret" names a file out of the git directory: never read
	}
	branch = strings.TrimPrefix(ref, "refs/heads/")
	for _, dir := range []string{gitDir, commonDir} {
		if c, err := readFile(filepath.Join(dir, filepath.FromSlash(ref))); err == nil {
			return branch, sha(string(c))
		}
	}
	return branch, sha(packedRef(filepath.Join(commonDir, "packed-refs"), ref))
}

func packedRef(path, ref string) string {
	content, err := readFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(content), "\n") {
		if sha, name, found := strings.Cut(strings.TrimSpace(line), " "); found && name == ref {
			return sha
		}
	}
	return ""
}

// NormalizeRemote turns a clone URL into host/group/repo, dropping credentials, scheme, port and ".git":
// "https://ci-token:secret@gitlab.example.com/acme/shop.git" and "git@gitlab.example.com:acme/shop.git"
// both become "gitlab.example.com/acme/shop".
func NormalizeRemote(remote string) string {
	remote = redact.Repository(strings.TrimSpace(remote))
	if remote == "" {
		return ""
	}
	var host, p string
	if strings.Contains(remote, "://") {
		u, err := url.Parse(remote)
		if err != nil {
			return ""
		}
		host, p = u.Hostname(), u.Path
	} else {
		// scp-like: [user@]host:path
		hostPart, pathPart, found := strings.Cut(remote, ":")
		if !found {
			return "" // a local path
		}
		if at := strings.LastIndex(hostPart, "@"); at >= 0 {
			hostPart = hostPart[at+1:]
		}
		host, p = hostPart, pathPart
	}
	p = strings.TrimSuffix(strings.Trim(p, "/"), ".git")
	if len(host) < 2 || p == "" { // one letter: a Windows drive (C:\Users\...)
		return ""
	}
	return strings.ToLower(host) + "/" + p
}
