package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/trackmydeps/cli/internal/upload"
)

const clean = `"project":{"id":3,"name":"shop"},"stored":true,"summary":{"critical":0,"high":0,"medium":0,"low":0}`

// answering starts a server that gives body to every request.
func answering(t *testing.T, body string) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }))
	t.Cleanup(server.Close)
	return server.URL
}

// echoing starts a server that answers like the real one for an inventory without findings: every entry sent with an
// uncheckedReason comes back as unchecked. body is the last upload.
func echoing(t *testing.T) (url string, body *string) {
	t.Helper()
	body = new(string)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		*body = string(raw)
		var sent upload.Payload
		_ = json.Unmarshal(raw, &sent)
		unchecked := []upload.Unchecked{}
		for _, l := range sent.Lockfiles {
			for _, p := range l.Packages {
				if p.UncheckedReason != "" {
					unchecked = append(unchecked, upload.Unchecked{LockfilePath: l.Path, Package: p.Name, Version: p.Version, Reason: p.UncheckedReason})
				}
			}
		}
		out, _ := json.Marshal(unchecked)
		_, _ = io.WriteString(w, `{`+clean+`,"findings":[],"unchecked":`+string(out)+`}`)
	}))
	t.Cleanup(server.Close)
	return server.URL, body
}

// C1: a 200 that isn't a complete scan result (a proxy's page, another API) is never a clean scan.
func TestAnAnswerWithoutAResultIsNeverClean(t *testing.T) {
	for _, body := range []string{
		`{}`, `null`, `[]`, `""`, ``, `<html>`, `{"error":"x"}`, `{"status":"ok"}`,
		`{"project":{"id":3,"name":"shop"}}`,
		`{"project":{"id":3,"name":"shop"},"summary":{"critical":0,"high":0,"medium":0,"low":0}}`,
		`{"project":{"id":3,"name":"shop"},"summary":{"critical":0,"high":0,"medium":0,"low":0},"findings":null}`,
		`{"project":{"id":3,"name":"shop"},"findings":[]}`,
		`{"summary":{"critical":0,"high":0,"medium":0,"low":0},"findings":[]}`,
	} {
		for _, format := range []string{"table", "json"} {
			code, _, stderr := run(t, []string{"scan", "--format", format, project(t)}, answering(t, body))
			if code != ExitUpload || !strings.Contains(stderr, "CVE_MONITOR_URL") {
				t.Errorf("%s %q: exit %d: %s", format, body, code, stderr)
			}
		}
	}
	// A disabled project's answer has no stored scan but is complete.
	if code, _, stderr := run(t, []string{"scan", project(t)}, answering(t, `{"project":{"id":null,"name":"shop","url":null},"stored":false,"scan":null,"summary":{"critical":0,"high":0,"medium":0,"low":0},"findings":[]}`)); code != ExitOK {
		t.Errorf("a complete answer: exit %d: %s", code, stderr)
	}
}

// C2: the token and the inventory go to the configured address only, whatever it answers.
func TestRedirectsAreNeverFollowed(t *testing.T) {
	reached := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached++
		_, _ = io.WriteString(w, `{`+clean+`,"findings":[]}`)
	}))
	defer other.Close()
	for _, status := range []int{301, 302, 303, 307, 308} {
		requests := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests++
			http.Redirect(w, r, other.URL+"/login?token=s3cr3t", status)
		}))
		code, stdout, stderr := run(t, []string{"scan", project(t)}, server.URL)
		server.Close()
		if code != ExitUpload || !strings.Contains(stderr, "redirect") || strings.Contains(stdout+stderr, "s3cr3t") {
			t.Errorf("%d: exit %d: %s", status, code, stderr)
		}
		if requests != 1 {
			t.Errorf("%d: %d requests, a redirect isn't retried", status, requests)
		}
	}
	if reached > 0 {
		t.Fatalf("followed %d redirects", reached)
	}
}

func TestTheURLMustBeHTTPSUnlessItIsLoopback(t *testing.T) {
	for _, url := range []string{
		"http://192.0.2.1", "http://cve.example.com", "http://localhost.example.com", "http://127.0.0.1.example.com",
		"http://127.1", "http://0.0.0.0", "http://[::]", "http://host.docker.internal:8088", "ftp://localhost", "cve.example.com",
		"localhost:8088", "https://", "https://user:s3cr3t@cve.example.com", "https://s3cr3t@cve.example.com",
		"https://cve.example.com?token=s3cr3t", "https://cve.example.com/#s3cr3t", "http://s3cr3t@localhost", "https://a b", "https://x:s3cr3t",
	} {
		code, stdout, stderr := run(t, []string{"scan", project(t)}, url)
		if code != ExitUsage || !strings.Contains(stderr, "CVE_MONITOR_URL") || strings.Contains(stdout+stderr, "s3cr3t") {
			t.Errorf("%s: exit %d: %s", url, code, stderr)
		}
	}
	for _, url := range []string{"https://cve.example.com", "https://cve.example.com:8443/base/", "http://localhost:8088", "http://LOCALHOST", "http://127.0.0.1:80", "http://127.8.8.8", "http://[::1]:8088/"} {
		if msg := checkURL(url); msg != "" {
			t.Errorf("%s: %s", url, msg)
		}
	}
}

// C3: what can't be read is sent and reported as not checked and fails the run; it never just disappears.
func TestFilesThatCannotBeReadFailTheRun(t *testing.T) {
	utf16 := "\xff\xfer\x00e\x00q\x00=\x00=\x001\x00"
	lfs := "version https://git-lfs.github.com/spec/v1\noid sha256:4d7a\nsize 12345\n"
	for _, c := range []struct {
		name        string
		files       map[string]string
		links       map[string]string
		want, entry string // the reason and the entry's name
	}{
		{"a symlinked lockfile", nil, map[string]string{"package-lock.json": "locks/npm.json"}, "file-rejected", "package-lock.json"},
		{"a dangling lockfile link", nil, map[string]string{"yarn.lock": "nowhere"}, "file-rejected", "yarn.lock"},
		{"composer.lock without packages", map[string]string{"composer.lock": "{}"}, nil, "file-rejected", "composer.lock"},
		{"an npm lock without packages", map[string]string{"package-lock.json": `{"lockfileVersion": 3}`}, nil, "file-rejected", "package-lock.json"},
		{"an empty lockfile", map[string]string{"yarn.lock": ""}, nil, "file-rejected", "yarn.lock"},
		{"a broken lockfile", map[string]string{"package-lock.json": "{"}, nil, "file-rejected", "package-lock.json"},
		{"an LFS pointer for a lockfile", map[string]string{"Gemfile.lock": lfs}, nil, "file-rejected", "Gemfile.lock"},
		{"requirements in UTF-16", map[string]string{"requirements.txt": utf16}, nil, "file-rejected", "requirements.txt"},
		{"a missing include", map[string]string{"requirements.txt": "a==1\n-r nope.txt\n"}, nil, "include-unreadable", "requirements.txt line 2"},
		{"an include above the root", map[string]string{"requirements.txt": "-r ../x.txt\n"}, nil, "include-unreadable", "requirements.txt line 1"},
		{"an absolute include", map[string]string{"requirements.txt": "-r /etc/x.txt\n"}, nil, "include-unreadable", "requirements.txt line 1"},
		{"an include by URL", map[string]string{"requirements.txt": "-r https://u:s3cr3t@example.com/x.txt\n"}, nil, "include-unreadable", "requirements.txt line 1"},
		{"a missing scanned include", map[string]string{"requirements.txt": "-r requirements/base.txt\n"}, nil, "include-unreadable", "requirements.txt line 1"},
		{"an include in UTF-16", map[string]string{"requirements.txt": "-r x.txt\n", "x.txt": utf16}, nil, "include-unreadable", "requirements.txt line 1"},
		{"an LFS pointer for a library", map[string]string{"lib/libz.a": lfs}, nil, "binary-unreadable", "libz.a"},
		{"a damaged archive", map[string]string{"lib/libz.a": "!<arch>\nnot a member header, sixty bytes of something else entirely.."}, nil, "binary-unreadable", "libz.a"},
	} {
		t.Run(c.name, func(t *testing.T) {
			url, body := echoing(t)
			root := project(t)
			writeFile(t, root, "sub/locks/npm.json", lock)
			for name, content := range c.files {
				writeFile(t, root, "sub/"+name, content)
			}
			for name, target := range c.links {
				if err := os.Symlink(target, filepath.Join(root, "sub", name)); err != nil {
					t.Fatal(err)
				}
			}
			code, stdout, stderr := run(t, []string{"scan", root}, url)
			if code != ExitUsage {
				t.Errorf("exit %d, want %d\n%s%s", code, ExitUsage, stdout, stderr)
			}
			if !strings.Contains(*body, `"uncheckedReason":"`+c.want+`"`) || !strings.Contains(*body, c.entry+`"`) || !strings.Contains(*body, `"lodash"`) {
				t.Errorf("sent %s", *body)
			}
			if !strings.Contains(stdout, c.entry) || !strings.Contains(stdout, "Failing: ") || strings.Contains(stdout, "("+c.want+")") {
				t.Errorf("the report names it and says why:\n%s", stdout)
			}
			if strings.Contains(stdout+stderr+*body, "s3cr3t") {
				t.Errorf("a secret left: %s%s%s", stdout, stderr, *body)
			}
		})
	}
}

// A link to a lockfile that is scanned anyway hides nothing; an empty project's lockfile is no failure either.
func TestHarmlessLinksAndEmptyLockfilesPass(t *testing.T) {
	url, _ := echoing(t)
	root := project(t)
	writeFile(t, root, "php/composer.lock", `{"packages": [], "packages-dev": []}`)
	writeFile(t, root, "node/package-lock.json", `{"name": "x", "lockfileVersion": 3, "packages": {"": {}}}`)
	writeFile(t, root, "yarn/yarn.lock", "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n\n\n")
	writeFile(t, root, "pnpm/pnpm-lock.yaml", "lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n")
	writeFile(t, root, "gradle/gradle.lockfile", "# This is a Gradle generated file for dependency locking.\nempty=classpath\n")
	writeFile(t, root, "rust/Cargo.lock", "version = 4\n\n[[package]]\nname = \"x\"\nversion = \"0.1.0\"\n")
	writeFile(t, root, "uv/uv.lock", "version = 1\nrequires-python = \">=3.12\"\n")
	writeFile(t, root, "poetry/poetry.lock", "package = []\n\n[metadata]\nlock-version = \"2.0\"\n")
	writeFile(t, root, "pipenv/Pipfile.lock", `{"_meta": {}, "default": {}, "develop": {}}`)
	writeFile(t, root, "go/go.mod", "module example.com/x\n")
	writeFile(t, root, "go/go.sum", "")
	writeFile(t, root, "nuget/packages.lock.json", `{"version": 1, "dependencies": {"net8.0": {}}}`)
	writeFile(t, root, "py/requirements.txt", "# nothing yet\n")
	if err := os.Symlink("../package-lock.json", filepath.Join(root, "php/package-lock.json")); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := run(t, []string{"scan", root}, url); code != ExitOK {
		t.Fatalf("exit %d\n%s%s", code, stdout, stderr)
	}
}

// C4: a priority this version doesn't know is printed and counts as critical.
func TestAnUnknownPriorityCountsAsCritical(t *testing.T) {
	url := answering(t, `{`+clean+`,"findings":[{"lockfilePath":"package-lock.json","advisoryId":"CVE-X","package":"lodash","installedVersion":"4","priority":"urgent"}]}`)
	for _, level := range []string{"low", "critical"} {
		code, stdout, _ := run(t, []string{"scan", "--fail-on", level, project(t)}, url)
		if code != ExitFindings || !strings.Contains(stdout, "CVE-X") || !strings.Contains(stdout, "URGENT (1)") {
			t.Errorf("--fail-on %s: exit %d:\n%s", level, code, stdout)
		}
	}
}

// C5: "-r" follows text files only and nothing but valid requirement lines leaves; the rest is told by file and line.
func TestRequirementIncludesNeverLeakTheirContent(t *testing.T) {
	url, body := echoing(t)
	root := project(t)
	writeFile(t, root, "requirements.txt", "-r .env\n-r secrets.txt\n-r id_rsa\nflask\nDB_PASSWORD=S3CRETmain\nrequests==2.31.0\n")
	writeFile(t, root, ".env", "ghp_S3CRETenv\n")
	writeFile(t, root, "id_rsa", "S3CRETrsa\n")
	writeFile(t, root, "secrets.txt", "ghp_S3CRETtoken\nTOKEN=S3CRETvalue\nhello S3CRETworld\nurllib3==2.0.7\nname: S3CRETyaml\nS3CRETkey+/x==\nidna>=3\n")

	code, stdout, stderr := run(t, []string{"scan", root}, url)
	if strings.Contains(strings.ToLower(stdout+stderr+*body), "s3cret") {
		t.Fatalf("content left:\n%s\n%s\n%s", stdout, stderr, *body)
	}
	if code != ExitUsage {
		t.Errorf("exit %d, want %d", code, ExitUsage)
	}
	for _, want := range []string{
		`"name":"flask"`, `"name":"requests","version":"2.31.0"`, `"name":"urllib3","version":"2.0.7"`, `"name":"idna"`,
		`"name":"requirements.txt line 1","version":"","isDev":null,"isDirect":null,"uncheckedReason":"include-unreadable"`,
		`requirements.txt line 3`, `requirements.txt line 5`,
		`"name":"secrets.txt line 1","version":"","isDev":null,"isDirect":null,"uncheckedReason":"requirement-unpinned"`,
		`"name":"secrets.txt line 2","version":"","isDev":null,"isDirect":null,"uncheckedReason":"requirement-unreadable"`,
		`secrets.txt line 3`, `secrets.txt line 5`, `secrets.txt line 6`,
	} {
		if !strings.Contains(*body, want) {
			t.Errorf("the upload lacks %s:\n%s", want, *body)
		}
	}
	if !strings.Contains(stdout, "secrets.txt line 2") {
		t.Errorf("the report names the lines:\n%s", stdout)
	}
}

// A normal project: "-r base.txt" with bare names is listed by file and line, never failing the run on its own.
func TestBareNamesInAnIncludeDoNotFailTheRun(t *testing.T) {
	url, body := echoing(t)
	root := project(t)
	writeFile(t, root, "requirements.txt", "-r base.txt\npytest\n")
	writeFile(t, root, "base.txt", "# web\ndjango\ncelery[redis] ; python_version >= '3.9'\n\npsycopg2==2.9.9\n")
	code, stdout, stderr := run(t, []string{"scan", "--fail-on", "low", root}, url)
	if code != ExitOK {
		t.Fatalf("exit %d:\n%s%s", code, stdout, stderr)
	}
	if strings.Contains(*body, "django") || strings.Contains(*body, "celery") || !strings.Contains(*body, `"psycopg2"`) || !strings.Contains(*body, `"pytest"`) {
		t.Errorf("sent %s", *body)
	}
	if !strings.Contains(stdout, "base.txt line 2, base.txt line 3") {
		t.Errorf("listed by file and line:\n%s", stdout)
	}
}

// Credentials in any URL of the tree: never sent, printed or logged.
func TestCredentialsInURLsNeverLeave(t *testing.T) {
	const u, sha = "https://S3CRETuser:S3CRETpass@git.example.com/", "0123456789012345678901234567890123456789"
	root := project(t)
	for name, content := range map[string]string{
		"py/requirements.txt": "--index-url " + u + "simple?token=S3CRETq\n--extra-index-url=" + u + "\n-f " + u + "\n--trusted-host x\n" +
			"-e git+" + u + "a/b.git@v1#egg=mylib\nurl-dep @ " + u + "x.whl?token=S3CRETq\ngit+" + u + "c/d.git\n" + u + "e.whl\n-r inc.txt\n-c " + u + "c.txt\n",
		"py/inc.txt":      "other @ git+" + u + "x/y.git\n" + u + "z.tar.gz\n",
		"yarn1/yarn.lock": "# yarn lockfile v1\n\n\"" + u + "p.tgz?token=S3CRETq\":\n  version \"1.0.0\"\n  resolved \"" + u + "p.tgz\"\n\n\"https://S3CRETtok@git.example.com/q.tgz\":\n  version \"1.0.0\"\n\n\"foo@" + u + "foo.tgz\":\n  version \"1.2.3\"\n\n\"bar@" + u + "bar.tgz\":\n  resolved \"" + u + "bar.tgz\"\n",
		"yarn3/yarn.lock": "# x\n\n__metadata:\n  version: 8\n\n\"foo@git+" + u + "foo.git\":\n  version: 1.0.0\n  resolution: \"foo@git+" + u + "foo.git#commit=" + sha + "\"\n",
		"yarn4/yarn.lock": "# yarn lockfile v1\n\n\"foo@" + u + "foo.tgz\":\n  version \"1.2.3\"\n\n\"https://S3CRETtok@git.example.com/q.tgz\":\n  version \"1.0.0\"\n",
		"pnpm9/pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      foo:\n        specifier: git+" + u + "foo.git\n        version: git+" + u + "foo.git#" + sha + "\n" +
			"packages:\n  foo@git+" + u + "foo.git#" + sha + ":\n    resolution: {commit: x, repo: " + u + "foo.git, type: git}\n    version: 1.0.0\n  bar@" + u + "bar.tgz?token=S3CRETq:\n    resolution: {tarball: x}\n",
		"pnpm6/pnpm-lock.yaml":  "lockfileVersion: '6.0'\npackages:\n  '@S3CRETuser:S3CRETpass@git.example.com/x.tgz':\n    resolution: {tarball: x}\n    dev: false\n",
		"npm/package-lock.json": `{"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"version": "git+` + u + `a.git#` + sha + `", "resolved": "` + u + `a.tgz"}, "node_modules/b": {"name": "` + u + `", "version": "1.0.0"}}}`,
		"php/composer.lock":     `{"packages": [{"name": "acme/x", "version": "dev-main", "source": {"url": "` + u + `x.git"}, "dist": {"url": "` + u + `x.zip"}}], "packages-dev": []}`,
		"cmake/CMakeLists.txt": "FetchContent_Declare(a GIT_REPOSITORY " + u + "a.git GIT_TAG v1)\nFetchContent_Declare(b URL " + u + "b.tgz?token=S3CRETq)\n" +
			"CPMAddPackage(\"" + u + "c.zip?token=S3CRETq\")\nCPMAddPackage(\"" + u + "${X}.git@1\")\nCPMAddPackage(GIT_REPOSITORY " + u + "${Y}/d.git GIT_TAG v1)\n" +
			"FetchContent_Declare(e GIT_REPOSITORY https://S3CRETuser:S3/CRETpass@git.example.com/e.git GIT_TAG v1)\nFetchContent_Declare(f GIT_REPOSITORY https://S3CRETuser:12ab/S3CRETpass@git.example.com/f.git GIT_TAG v1)\n" +
			"FetchContent_Declare(g GIT_REPOSITORY S3CRETuser:S3CRETpass@git.example.com/g.git GIT_TAG v1)\nFetchContent_Declare(h GIT_REPOSITORY https://S3CRETuser:S3#CRETpass@git.example.com/h.git GIT_TAG v1)\n",
		// Addresses without a scheme.
		"bare/CMakeLists.txt": "FetchContent_Declare(a GIT_REPOSITORY S3CRETtok@git.example.com/a.git GIT_TAG v1)\nFetchContent_Declare(b GIT_REPOSITORY git.example.com/b.git?private_token=S3CRETq GIT_TAG v1)\n" +
			"FetchContent_Declare(c GIT_REPOSITORY S3CRETtok@gitserver/c GIT_TAG v1)\nFetchContent_Declare(d GIT_REPOSITORY gitserver/d?token=S3CRETq GIT_TAG v1)\nFetchContent_Declare(e GIT_REPOSITORY https:/S3CRETuser:S3CRETpass@git.example.com/e GIT_TAG v1)\nCPMAddPackage(URL S3CRETtok@git.example.com/f.zip?token=S3CRETq)\n",
		"bare/meson/meson.build":         "project('x')\n",
		"bare/meson/subprojects/a.wrap":  "[wrap-git]\nurl = S3CRETtok@git.example.com/a.git?token=S3CRETq\nrevision = v1\n",
		"bare/npm/package-lock.json":     `{"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"version": "S3CRETtok@git.example.com/a"}, "node_modules/b": {"version": "gitserver/b?token=S3CRETq"}, "node_modules/c": {"version": "S3CRETtok@gitserver/c"}, "node_modules/d": {"version": "S3CRETuser:S3CRETpass@git.example.com:x/d"}}}`,
		"bare/php/composer.lock":         `{"packages": [{"name": "acme/a", "version": "S3CRETtok@git.example.com/a?token=S3CRETq"}], "packages-dev": []}`,
		"bare/py/requirements.txt":       "a @ S3CRETtok@git.example.com/a.whl\nb @ git.example.com/b.whl?token=S3CRETq\n-e S3CRETtok@git.example.com/c\n--index-url S3CRETtok@git.example.com/simple\n",
		"bare/conan/conanfile.txt":       "[requires]\nzlib/1.3.1\nS3CRETtok@git.example.com/x\nfoo/git.example.com/x?token=S3CRETq\n",
		"meson/meson.build":              "project('x')\n",
		"meson/subprojects/a.wrap":       "[wrap-git]\nurl = " + u + "a.git?token=S3CRETq\nrevision = v1\npush-url = " + u + "\n",
		"meson/subprojects/b.wrap":       "[wrap-git]\nurl = " + u + "b.git\n",
		"meson/subprojects/c.wrap":       "[wrap-hg]\nurl = " + u + "c\nrevision = tip\n",
		"meson/subprojects/d.wrap":       "[wrap-file]\nsource_url = " + u + "d.tgz\n",
		"conan/conanfile.txt":            "[requires]\nzlib/1.3.1\n" + u + "x\nfoo/" + u + "\n",
		"conan2/conanfile.py":            "class X:\n    requires = \"zlib/1.3.1\", f\"foo/{X}@" + u + "\"\n",
		"vcpkg/vcpkg.json":               `{"dependencies": ["zlib"]}`,
		"vcpkg/vcpkg-configuration.json": `{"default-registry": {"kind": "git", "repository": "` + u + `r", "baseline": "` + sha + `"}}`,
		".git/HEAD":                      "ref: refs/heads/main\n",
		".git/config":                    "[remote \"origin\"]\n\turl = " + u + "acme/shop.git?token=S3CRETq\n",
	} {
		writeFile(t, root, name, content)
	}
	index, err := os.ReadFile("../submodule/testdata/index-v4")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, root, "sub/.git/index", string(index))
	writeFile(t, root, "sub/.git/HEAD", "ref: refs/heads/main\n")
	writeFile(t, root, "sub/.git/config", "[remote \"origin\"]\n\turl = "+u+"acme/shop.git\n")
	modules, err := os.ReadFile("../submodule/testdata/repo.gitmodules")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, root, "sub/.gitmodules", strings.ReplaceAll(string(modules), "https://", "https://S3CRETuser:S3CRETpass@"))

	check := func(what, out string) {
		t.Helper()
		lower := strings.ToLower(out)
		for _, secret := range []string{"s3cret", "cretpass", "token="} {
			if i := strings.Index(lower, secret); i >= 0 {
				t.Errorf("%s: %q in ...%s...", what, secret, out[max(0, i-160):min(len(out), i+80)])
			}
		}
	}
	url, body := echoing(t)
	for _, format := range []string{"table", "json"} {
		_, stdout, stderr := run(t, []string{"scan", "--format", format, root}, url)
		check(format+" upload", *body)
		check(format+" stdout", stdout)
		check(format+" stderr", stderr)
	}
	for _, want := range []string{`"git.example.com/acme/shop"`, `"mylib"`, `"url-dep"`, `"https://git.example.com/a"`, `"acme/x"`, `"1.2.3"`, sha} {
		if !strings.Contains(*body, want) {
			t.Errorf("the upload lacks %s: %s", want, *body)
		}
	}
	code, stdout, stderr := run(t, []string{"scan", "--dry-run", root}, "")
	if code != ExitOK {
		t.Errorf("dry run: exit %d: %s", code, stderr)
	}
	check("dry run", stdout+stderr)

	// The network error names the server without what follows its host.
	_, _, stderr = run(t, []string{"scan", project(t)}, "http://127.0.0.1:1")
	if !strings.Contains(stderr, "Could not reach") {
		t.Errorf("stderr: %s", stderr)
	}
}

// C6: a repository on this machine is named by its last folder, never by its path.
func TestLocalPathsAreNotSent(t *testing.T) {
	root := project(t)
	writeFile(t, root, "CMakeLists.txt", strings.Join([]string{
		"FetchContent_Declare(a GIT_REPOSITORY /home/jan.novak/work/lib-a.git GIT_TAG v1)",
		"FetchContent_Declare(b GIT_REPOSITORY file:///home/jan.novak/work/lib-b GIT_TAG v1)",
		"FetchContent_Declare(c GIT_REPOSITORY C:/Users/jan.novak/lib-c GIT_TAG v1)",
		`FetchContent_Declare(d GIT_REPOSITORY "C:\\Users\\jan.novak\\lib-d" GIT_TAG v1)`,
		"FetchContent_Declare(e GIT_REPOSITORY ~jan.novak/lib-e GIT_TAG v1)",
		"CPMAddPackage(GIT_REPOSITORY /home/jan.novak/${X}/lib-f GIT_TAG v1)",
		"CPMAddPackage(URL file:///home/jan.novak/lib-g.zip)",
		"CPMAddPackage(URL /home/jan.novak/lib-h.zip)",
	}, "\n"))
	writeFile(t, root, ".git/HEAD", "ref: refs/heads/main\n")
	writeFile(t, root, ".git/config", "[remote \"origin\"]\n\turl = C:\\Users\\jan.novak\\shop\n")
	url, body := echoing(t)
	_, stdout, stderr := run(t, []string{"scan", root}, url)
	if strings.Contains(stdout+stderr+*body, "novak") {
		t.Fatalf("a local path left:\n%s\n%s\n%s", stdout, stderr, *body)
	}
	for _, lib := range []string{"lib-a", "lib-b", "lib-c", "lib-d", "lib-e", "lib-f", "lib-g", "lib-h"} {
		if !strings.Contains(*body, `"name":"`+lib) {
			t.Errorf("%s is missing: %s", lib, *body)
		}
	}
}

// C7: one crafted file is reported as not checked; the rest of the tree is still scanned.
func TestACraftedFileDoesNotStopTheScan(t *testing.T) {
	url, body := echoing(t)
	root := project(t)
	writeFile(t, root, "go/go.mod", "module x\n\f\nrequire example.com/a v1.0.0\n")
	writeFile(t, root, "go/go.sum", "")
	// Index version 4 whose first path strips a negative number of bytes.
	entry := make([]byte, 62)
	index := "DIRC\x00\x00\x00\x04\x00\x00\x00\x01" + string(entry) + "\xff\xff\xff\xff\xff\xff\xff\xff\x7f" + "x\x00"
	writeFile(t, root, "sub/.git/index", index)
	writeFile(t, root, "sub/.gitmodules", "[submodule \"z\"]\n\tpath = z\n\turl = https://github.com/madler/zlib\n")
	code, stdout, stderr := run(t, []string{"scan", root}, url)
	if code != ExitUsage || !strings.Contains(*body, `"lodash"`) || !strings.Contains(*body, `"example.com/a"`) || !strings.Contains(*body, `{"path":"sub/.gitmodules","ecosystem":"GIT","packages":[{"name":".gitmodules"`) {
		t.Fatalf("exit %d\n%s%s\n%s", code, stdout, stderr, *body)
	}
}

type failingWriter struct{ after int }

func (w *failingWriter) Write(p []byte) (int, error) {
	if w.after--; w.after < 0 {
		return 0, errors.New("no space left on device")
	}
	return len(p), nil
}

// C11: output that couldn't be written is no success.
func TestAFailedWriteIsNeverASuccess(t *testing.T) {
	url, _ := echoing(t)
	for _, args := range [][]string{{"version"}, {"scan", "--dry-run", project(t)}, {"scan", project(t)}, {"scan", "--format", "json", project(t)}} {
		var stderr bytes.Buffer
		code := Run(context.Background(), args, Env{
			Getenv: func(k string) string { return map[string]string{"CVE_MONITOR_URL": url, "CVE_MONITOR_TOKEN": "x"}[k] },
			Stdout: &failingWriter{}, Stderr: &stderr, HTTP: upload.NewHTTPClient(), Sleep: func(time.Duration) {},
		}, Build{})
		if code != ExitUpload || !strings.Contains(stderr.String(), "no space left on device") {
			t.Errorf("%v: exit %d: %s", args, code, stderr.String())
		}
	}
}

// The exit code when several things happened: 2 (not checked, needs a change), then 3 (not checked, run again), then
// 1 (findings); the findings are printed whatever it is.
func TestExitCodePrecedence(t *testing.T) {
	finding := `{"lockfilePath":"package-lock.json","advisoryId":"CVE-X","package":"lodash","installedVersion":"4","priority":"high"}`
	reason := func(r string) string {
		return `{"lockfilePath":"a/yarn.lock","package":"p","version":"","reason":"` + r + `"}`
	}
	for _, c := range []struct {
		unchecked []string
		findings  string
		want      int
	}{
		{nil, "", ExitOK},
		{nil, finding, ExitFindings},
		{[]string{""}, "", ExitOK},
		{[]string{"requirement-unpinned"}, "", ExitOK},
		{[]string{"requirement-unpinned"}, finding, ExitFindings},
		{[]string{"cmake-variable"}, "", ExitOK},
		{[]string{"commit-query-failed"}, "", ExitUpload},
		{[]string{"fork-lookup-failed"}, "", ExitUpload},
		{[]string{"ref-lookup-failed"}, finding, ExitUpload},
		{[]string{"git-dependencies-capped"}, "", ExitUsage},
		{[]string{"kernel-builds-capped"}, finding, ExitUsage},
		{[]string{"file-rejected"}, finding, ExitUsage},
		{[]string{"ref-lookup-failed", "file-rejected"}, finding, ExitUsage},
	} {
		list := make([]string, len(c.unchecked))
		for i, r := range c.unchecked {
			list[i] = reason(r)
		}
		url := answering(t, `{`+clean+`,"findings":[`+c.findings+`],"unchecked":[`+strings.Join(list, ",")+`]}`)
		for _, format := range []string{"table", "json"} {
			code, stdout, stderr := run(t, []string{"scan", "--fail-on", "low", "--format", format, project(t)}, url)
			if code != c.want {
				t.Errorf("%v with findings %v (%s): exit %d, want %d", c.unchecked, c.findings != "", format, code, c.want)
			}
			if c.findings != "" && !strings.Contains(stdout, "CVE-X") {
				t.Errorf("%v (%s): the finding isn't printed:\n%s", c.unchecked, format, stdout)
			}
			if told := stdout + stderr; code != ExitOK && !strings.Contains(told, "Failing: ") || format == "json" && !json.Valid([]byte(stdout)) {
				t.Errorf("%v (%s): the reason isn't told, or the JSON is broken:\n%s", c.unchecked, format, told)
			}
		}
	}
	// An incomplete check never hides behind --fail-on none.
	if code, _, _ := run(t, []string{"scan", project(t)}, answering(t, `{`+clean+`,"findings":[],"unchecked":[`+reason("ref-lookup-failed")+`]}`)); code != ExitUpload {
		t.Errorf("without --fail-on: exit %d", code)
	}
}

// The settings file of the scanned tree: never through a link, never quoted in an error, and what it hides is told.
func TestTheSettingsFileCannotHideOrLeak(t *testing.T) {
	root := project(t)
	writeFile(t, root, ".env", "ghp_S3CRET\n")
	if err := os.Symlink(".env", filepath.Join(root, ".cvemonitor.yml")); err != nil {
		t.Fatal(err)
	}
	for _, content := range []string{"", "ghp_S3CRET\n", "S3CRET: x\n", "project: [S3CRET\n", "project: *S3CRET\n", strings.Repeat("# x\n", 1<<15)} {
		if content != "" {
			_ = os.Remove(filepath.Join(root, ".cvemonitor.yml"))
			writeFile(t, root, ".cvemonitor.yml", content)
		}
		code, stdout, stderr := run(t, []string{"scan", "--dry-run", root}, "")
		if code != ExitUsage || strings.Contains(stdout+stderr, "S3CRET") || !strings.Contains(stderr, ".cvemonitor.yml") {
			t.Errorf("%.20q: exit %d: %s", content, code, stderr)
		}
	}
	writeFile(t, root, ".cvemonitor.yml", "project: other/name\nignore: [legacy]\n")
	_, _, stderr := run(t, []string{"scan", "--dry-run", root}, "")
	if !strings.Contains(stderr, "other/name") || !strings.Contains(stderr, "legacy") {
		t.Errorf("what the file sets is told: %s", stderr)
	}
}

// A container's mount point is no project name: every repository mounted there would be the same project.
func TestAGenericFolderIsNoProjectName(t *testing.T) {
	root := filepath.Join(t.TempDir(), "src")
	writeFile(t, root, "package-lock.json", lock)
	if code, _, stderr := run(t, []string{"scan", "--dry-run", root}, ""); code != ExitUsage || !strings.Contains(stderr, "--project") {
		t.Errorf("exit %d: %s", code, stderr)
	}
	if code, _, stderr := run(t, []string{"scan", "--dry-run", "--project", "acme/shop", root}, ""); code != ExitOK {
		t.Errorf("exit %d: %s", code, stderr)
	}
}

// Nothing of the tree or the answer can start a CI command: "::error::" at a line's start (GitHub), "##[" and "##vso["
// anywhere in it (Azure Pipelines, GitHub's old form).
func TestOutputCannotStartACICommand(t *testing.T) {
	url, _ := echoing(t)
	root := project(t)
	writeFile(t, root, "::error::x/composer.lock", "{")
	writeFile(t, root, "a ##vso[task.setvariable variable=x]y/composer.lock", "{")
	for _, args := range [][]string{{"--format", "table"}, {"--format", "json"}, {"--dry-run"}} {
		_, stdout, stderr := run(t, append(append([]string{"scan"}, args...), root), url)
		for _, line := range strings.Split(stdout+stderr, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "::") || strings.Contains(line, "##[") || strings.Contains(line, "##vso[") {
				t.Errorf("%v: %s", args, line)
			}
		}
	}
}

// A server's kernel or package the server couldn't check: often nothing the user can fix, so no failing exit code, but
// never "0 critical" alone, in the JSON format neither.
func TestAnIncompleteServerCheckSaysSoWithoutFailing(t *testing.T) {
	url := answering(t, `{`+clean+`,"findings":[],"unchecked":[
		{"lockfilePath":"apk#Alpine:v3.21","package":"linux-lts","version":"6.12.13-r0","reason":"kernel-without-advisory-data"},
		{"lockfilePath":"apk#Alpine:v3.21","package":"linux","version":"6.18","reason":"running-kernel-not-found"},
		{"lockfilePath":"apk#Alpine:v3.21","package":"-oDPkg::x=\u001b[2J##[error]","version":"1","reason":"invalid-package-name"}]}`)
	for _, format := range []string{"table", "json"} {
		code, stdout, stderr := run(t, []string{"server", "--root", osRoot(t), "--name", "web-1", "--fail-on", "low", "--format", format}, url)
		told := stdout
		if format == "json" {
			told = stderr
		}
		if code != ExitOK || !strings.Contains(told, "INCOMPLETE: 3 not checked") || strings.Contains(stdout+stderr, "Failing") {
			t.Errorf("%s: exit %d\n%s%s", format, code, stdout, stderr)
		}
		if strings.ContainsAny(stdout+stderr, "\x1b") || strings.Contains(stdout+stderr, "##[") {
			t.Errorf("%s: not escaped: %q", format, stdout+stderr)
		}
	}
}

// Until the hourly limit frees a slot: exit 3 at once with the server's wait, not three quick tries.
func TestARateLimitPastTheTimeoutIsExitThree(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Retry-After", "1740")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":"Too many uploads in this organization; try again later."}`)
	}))
	defer server.Close()
	code, stdout, stderr := run(t, []string{"scan", project(t)}, server.URL)
	if code != ExitUpload || calls != 1 || stdout != "" || !strings.Contains(stderr, "29m0s") || !strings.Contains(stderr, "--timeout (10m0s)") || !strings.Contains(stderr, "in this organization") {
		t.Fatalf("exit %d after %d calls: %s%s", code, calls, stdout, stderr)
	}
}
