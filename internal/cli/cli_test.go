package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trackmydeps/cli/internal/upload"
)

const lock = `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"lodash": "^4"}}, "node_modules/lodash": {"version": "4.17.4"}}}`

func TestExitCodes(t *testing.T) {
	answer := `{"project":{"id":3,"name":"shop","url":"https://cve.example.com/projects/3"},"stored":true,
		"summary":{"critical":0,"high":1,"medium":0,"low":0},
		"findings":[
			{"lockfilePath":"package-lock.json","advisoryId":"GHSA-high","package":"lodash","installedVersion":"4.17.4","upgradeTarget":"4.17.21","priority":"high","ignored":false},
			{"lockfilePath":"package-lock.json","advisoryId":"GHSA-crit","package":"lodash","installedVersion":"4.17.4","priority":"critical","ignored":true}]}`
	informational := `{"project":{"id":3,"name":"shop"},"stored":true,"summary":{"critical":0,"high":0,"medium":0,"low":0},
		"findings":[
			{"lockfilePath":"go.mod","advisoryId":"GO-2026-1","package":"stdlib","installedVersion":"1.22.0","priority":"low","ignored":false,"informational":true},
			{"lockfilePath":"sbom.json#Debian:12","advisoryId":"DEBIAN-CVE-2026-1","package":"glibc","installedVersion":"2.36-9+deb12u10","priority":"critical","ignored":false,"informational":true}]}`
	for _, c := range []struct {
		name   string
		args   []string
		status int
		body   string
		want   int
	}{
		{"ok without a threshold", nil, 200, answer, ExitOK},
		{"a high finding fails --fail-on high", []string{"--fail-on", "high"}, 200, answer, ExitFindings},
		{"an ignored critical never fails", []string{"--fail-on", "critical"}, 200, answer, ExitOK},
		{"informational findings never fail, whatever the level", []string{"--fail-on", "low"}, 200, informational, ExitOK},
		{"bad --fail-on", []string{"--fail-on", "severe"}, 200, answer, ExitUsage},
		{"refused token", nil, 401, `{}`, ExitAuth},
		{"rejected inventory", nil, 422, `{"error":"limit reached"}`, ExitUsage},
		{"server down after retries", nil, 502, `{}`, ExitUpload},
	} {
		t.Run(c.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(c.status)
				_, _ = w.Write([]byte(c.body))
			}))
			defer server.Close()
			root := project(t)

			code, stdout, stderr := run(t, append(append([]string{"scan"}, c.args...), root), server.URL)
			if code != c.want {
				t.Fatalf("exit %d, want %d\nstdout: %s\nstderr: %s", code, c.want, stdout, stderr)
			}
			if strings.Contains(stdout+stderr, "cvm_secret") {
				t.Fatal("the token was printed")
			}
		})
	}
}

func TestTableOutput(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"project":{"id":3,"name":"shop","url":"https://cve.example.com/projects/3"},"stored":false,"summary":{"high":1},
			"findings":[{"lockfilePath":"package-lock.json","advisoryId":"GHSA-high","package":"lodash","installedVersion":"4.17.4","upgradeTarget":"4.17.21","priority":"high"},
				{"lockfilePath":"sbom.json#Debian:12","advisoryId":"DEBIAN-CVE-2026-1","package":"glibc","installedVersion":"2.36-9","priority":"high","informational":true},
				{"lockfilePath":".gitmodules","advisoryId":"CVE-2022-37434","package":"https://github.com/madler/zlib.git","installedVersion":"cacf7f1d4e3d44d871b605da3b647f07d718623f","fixedVersion":"1eb7682f845ac9e9bf9ae35bbfb3bad5dacbd91d","priority":"low","informational":true},
				{"lockfilePath":".gitmodules","advisoryId":"CVE-2021-3711","package":"https://github.com/openssl/openssl.git","installedVersion":"fd78df59b0f656aefe96e39533130454aa957c00","installedTag":"OpenSSL_1_1_1k","upgradeTarget":"openssl-3.0.22","releaseUnchecked":true,"priority":"low","informational":true},
				{"lockfilePath":".gitmodules","advisoryId":"CVE-2023-45853","package":"https://github.com/madler/zlib.git","installedVersion":"cacf7f1d4e3d44d871b605da3b647f07d718623f","installedTag":"v1.2.11","releaseUnchecked":true,"priority":"low","informational":true},
				{"lockfilePath":".gitmodules","advisoryId":"CVE-2023-0464","package":"https://github.com/openssl/openssl.git","installedVersion":"e2cf38527338bdd2afea82cc16432963dd9747a2","fixedVersions":["openssl-3.0.9","openssl-3.1.1","2c8f0e5fa9b6ee5508a0349e4572ddb74db5a703"],"fixBranch":"unknown","priority":"low","informational":true},
				{"lockfilePath":".gitmodules","advisoryId":"CVE-2023-0286","package":"https://github.com/openssl/openssl.git","installedVersion":"e2cf38527338bdd2afea82cc16432963dd9747a2","fixedVersion":"openssl-3.0.8","fixBranch":"unknown","priority":"low","informational":true},
				{"lockfilePath":".gitmodules","advisoryId":"CVE-2026-2673","package":"https://github.com/openssl/openssl.git","installedVersion":"e2cf38527338bdd2afea82cc16432963dd9747a2","fixedVersion":"2157c9d81f7b0bd7dfa25b960e928ec28e8dd63f","fixBranch":"other","priority":"low","informational":true},
				{"lockfilePath":".gitmodules","advisoryId":"CVE-2021-3449","package":"https://github.com/openssl/openssl.git","installedVersion":"e2cf38527338bdd2afea82cc16432963dd9747a2","priority":"low","informational":true,"disputed":true}]}`))
	}))
	defer server.Close()

	_, stdout, _ := run(t, []string{"scan", project(t)}, server.URL)
	for _, want := range []string{"HIGH (1)", "INFORMATIONAL (7), listed for reference, never fail the build", "glibc", "lodash", "4.17.21", "GHSA-high", "shop: 0 critical, 1 high, 0 medium, 0 low", "not stored", "https://cve.example.com/projects/3"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}
	if !strings.Contains(stdout, "cacf7f1  ") || !strings.Contains(stdout, "1eb7682  ") || strings.Contains(stdout, "cacf7f1d4e") {
		t.Errorf("submodule commits are shortened to 7 characters:\n%s", stdout)
	}
	if !strings.Contains(stdout, "OpenSSL_1_1_1k  ") || !strings.Contains(stdout, "openssl-3.0.22 (release status not checked)") || strings.Contains(stdout, "fd78df5") {
		t.Errorf("a submodule on a release tag shows the tag:\n%s", stdout)
	}
	if !strings.Contains(stdout, "none (release status not checked)") {
		t.Errorf("without a release list the server recommends nothing, and the table says so:\n%s", stdout)
	}
	if !strings.Contains(stdout, "openssl-3.0.9 / openssl-3.1.1 / 2c8f0e5  ") {
		t.Errorf("a submodule between tags lists every branch's fix:\n%s", stdout)
	}
	if i := strings.Index(stdout, "DISPUTED BY VERSION RANGES (1)"); i < 0 || !strings.Contains(stdout[i:], "CVE-2021-3449") || strings.Contains(stdout[:i], "CVE-2021-3449") {
		t.Errorf("a disputed finding is listed apart:\n%s", stdout)
	}
	if !strings.Contains(stdout, "openssl-3.0.8 (branch not confirmed)") || !strings.Contains(stdout, "none on its branch (other branches: 2157c9d)") {
		t.Errorf("a lone fix whose branch is unknown, or another branch's, says so:\n%s", stdout)
	}
	if strings.Contains(stdout, "package not checked") || strings.Contains(stdout, "packages not checked") {
		t.Errorf("an answer without unchecked packages (or an older server) says nothing about them:\n%s", stdout)
	}
}

func TestUncheckedPackagesAreCountedAndOnlyAFailedLookupFails(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"project":{"id":3,"name":"shop"},"stored":true,"summary":{"critical":0,"high":0,"medium":0,"low":0},"findings":[],
			"unchecked":[{"lockfilePath":"requirements.txt","package":"flask","version":""},{"lockfilePath":"requirements.txt","package":"requests","version":""},
				{"lockfilePath":".gitmodules","package":"https://github.com/aseprite/zlib.git","version":"51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf","reason":"fork-lookup-failed"}]}`))
	}))
	defer server.Close()

	code, stdout, _ := run(t, []string{"scan", "--fail-on", "low", project(t)}, server.URL)
	if code != ExitUpload {
		t.Fatalf("exit %d, want %d: a lookup that failed this time", code, ExitUpload)
	}
	if !strings.Contains(stdout, "\n2 packages not checked (no exact version)\n") {
		t.Errorf("output lacks the unchecked line:\n%s", stdout)
	}
	if !strings.Contains(stdout, "\n1 package not checked (GitHub or GitLab couldn't say whether the repository is a fork, scan again later)\n") {
		t.Errorf("a failed lookup says so, never like an unpinned package:\n%s", stdout)
	}
}

// The web's answer for an inventory the scanner refused (200, the target unchecked as file-rejected with the scanner's
// reason), and the reasons this CLI's own entries come back with: each says why in words, none by its bare name.
func TestRefusedFilesAndKnownReasonsAreExplained(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"project":{"id":3,"name":"shop"},"stored":true,"summary":{"critical":0,"high":0,"medium":0,"low":0},"findings":[],
			"unchecked":[{"lockfilePath":"web/package-lock.json","package":"package-lock.json","version":"","reason":"file-rejected","error":"These files could not be read within the time limit of one scan request."},
				{"lockfilePath":"api/go.mod","package":"transitive modules","version":"","reason":"go-mod-incomplete"},
				{"lockfilePath":"dpkg#Ubuntu:24.04:LTS","package":"nginx-common","version":"","reason":"dpkg-no-version"},
				{"lockfilePath":"dpkg#Ubuntu:24.04:LTS","package":"linux-signed","version":"","reason":"kernel-builds-capped"}]}`))
	}))
	defer server.Close()

	code, stdout, _ := run(t, []string{"scan", project(t)}, server.URL)
	if code != ExitUsage {
		t.Fatalf("exit %d, want %d: a file nothing was checked in fails the run", code, ExitUsage)
	}
	for _, want := range []string{
		"\nFailing: 1 file could not be read, so nothing in it was checked.\n",
		"\nweb/package-lock.json not checked (the scanner couldn't read it: These files could not be read within the time limit of one scan request.), so none of its packages were; the last scan's findings stay until it can be read\n",
		"\ntransitive modules not checked (a go.mod below go 1.17",
		"\n1 package not checked (dpkg lists the package as (partly) installed but names no version",
		"\n1 package not checked (too many kernel builds or kernel sources installed, and only the newest are checked",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "(file-rejected)") || strings.Contains(stdout, "(kernel-builds-capped)") {
		t.Errorf("a known reason is named in words:\n%s", stdout)
	}
}

func TestPrivateRepositoriesAreNamedNeverClean(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"project":{"id":3,"name":"shop"},"stored":true,"summary":{"critical":0,"high":1,"medium":0,"low":0},
			"findings":[{"lockfilePath":".gitmodules","advisoryId":"CVE-2021-3711","aliases":[],"package":"https://git.acme.internal/vendor/openssl.git","installedVersion":"fd78df59b0f656aefe96e39533130454aa957c00","installedTag":"OpenSSL_1_1_1k","fixedVersion":"OpenSSL_1_1_1l","upgradeTarget":"openssl-3.0.22","priority":"high","isDev":null,"isDirect":true,"ignored":false,"informational":false,"mirrorOf":"https://github.com/openssl/openssl","mirrorEvidence":"commit"}],
			"unchecked":[{"lockfilePath":".gitmodules","package":"https://git.acme.internal/vendor/zlib-patched.git","version":"3f9c15781638b3f18c5d2252a3296975c0befa0e","reason":"unmatched-fork","like":"https://github.com/madler/zlib"},
				{"lockfilePath":"subprojects/openssl.wrap","package":"https://github.com/frida-forks/openssl.git","version":"a94348d1cd4fb009e7c590fe4e193c2ea89f5ab8","reason":"unmatched-fork","like":"https://github.com/openssl/openssl"}],
			"private":[{"lockfilePath":".gitmodules","package":"https://git.acme.internal/vendor/tmd-relative-lib.git","version":"3f9c15781638b3f18c5d2252a3296975c0befa0e"}]}`))
	}))
	defer server.Close()

	code, stdout, _ := run(t, []string{"scan", project(t)}, server.URL)
	if code != ExitOK {
		t.Fatalf("exit %d, want %d", code, ExitOK)
	}
	for _, want := range []string{
		"https://git.acme.internal/vendor/openssl.git (mirror of openssl/openssl)",
		"\n2 repositories not checked (named like a library but pinned to a commit of its own, so the library's advisories can't be matched): vendor/zlib-patched (looks like madler/zlib), frida-forks/openssl (looks like openssl/openssl)\n",
		"\n1 private repository, no advisory database covers private code: vendor/tmd-relative-lib\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "(unmatched-fork)") {
		t.Errorf("unmatched-fork is a known reason:\n%s", stdout)
	}
}

func TestDryRunPrintsThePayloadAndSendsNothing(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("--dry-run must not send anything")
	}))
	defer server.Close()
	root := project(t)
	if err := os.WriteFile(filepath.Join(root, ".cvemonitor.yml"), []byte("project: acme/shop\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, stdout, _ := run(t, []string{"scan", "--dry-run", root}, server.URL)
	var payload upload.Payload
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil || code != ExitOK {
		t.Fatalf("exit %d, %v: %s", code, err, stdout)
	}
	if payload.Project.Name != "acme/shop" || payload.Lockfiles[0].Path != "package-lock.json" || payload.Lockfiles[0].Packages[0].Name != "lodash" {
		t.Fatalf("got %+v", payload)
	}
	if *payload.Lockfiles[0].Packages[0].IsDirect != true {
		t.Fatal("flags come from the lockfile")
	}
}

// A go.mod below go 1.17 lists only the modules the project requires itself: one unchecked entry stands for the rest
// (the engine's for a go.mod it reads, which an upload never reaches as a file).
func TestAnOldGoModSendsItsLeftOutModulesAsNotChecked(t *testing.T) {
	root := t.TempDir()
	for name, content := range map[string]string{
		".cvemonitor.yml": "project: acme/gateway\n",
		"old/go.mod":      "module old\n\ngo 1.16\n\nrequire example.com/a v1.0.0\n",
		"new/go.mod":      "module new\n\ngo 1.21\n\nrequire example.com/a v1.0.0\n",
		"old/go.sum":      "",
		"new/go.sum":      "",
	} {
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	code, stdout, stderr := run(t, []string{"scan", "--dry-run", root}, "")
	var payload upload.Payload
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil || code != ExitOK {
		t.Fatalf("exit %d, %v: %s%s", code, err, stdout, stderr)
	}
	markers := map[string]int{}
	for _, l := range payload.Lockfiles {
		for _, p := range l.Packages {
			if p.UncheckedReason != "" {
				markers[l.Path]++
				if p.Name != "transitive modules" || p.Version != "" || p.UncheckedReason != "go-mod-incomplete" || p.IsDev != nil || p.IsDirect != nil {
					t.Errorf("%s: %+v", l.Path, p)
				}
			}
		}
	}
	if !reflect.DeepEqual(markers, map[string]int{"old/go.mod": 1}) {
		t.Fatalf("markers %v:\n%s", markers, stdout)
	}
}

// A target past the web's budgets (10 MB for a lockfile with its manifest and includes or a CMake project's files,
// 1 MB for the files the web parses itself: Conan, vcpkg, .gitmodules, a meson.build with its wraps) is never read
// whole: it is sent as not checked (file-rejected), never left out or clean, and the rest is scanned. Only the wraps of
// a Meson project count, like the web: a large meson.build is no reason.
func TestTargetsPastTheirBudgetAreSentAsNotChecked(t *testing.T) {
	root := t.TempDir()
	padded := func(json string, size int) string {
		return json[:len(json)-1] + strings.Repeat(" ", size-len(json)) + "}"
	}
	cmake := "cmake_minimum_required(VERSION 3.20)\n"
	wrap := "[wrap-git]\nurl = https://github.com/madler/zlib.git\nrevision = v1.3.1\n"
	for name, content := range map[string]string{
		".cvemonitor.yml":                "project: acme/big\n",
		"big/package-lock.json":          padded(`{"lockfileVersion": 3}`, 10<<20+1),
		"edge/package-lock.json":         padded(`{"lockfileVersion": 3, "packages": {}}`, 10<<20),
		"sum/package-lock.json":          padded(`{"lockfileVersion": 3}`, 6<<20),
		"sum/package.json":               padded(`{"name": "sum"}`, 5<<20),
		"vcpkg.json":                     padded(`{"dependencies": ["zlib"]}`, 1<<20+1),
		"native/CMakeLists.txt":          cmake,
		"native/cmake/a.cmake":           strings.Repeat("#\n", 3<<20),
		"native/cmake/b.cmake":           strings.Repeat("#\n", 3<<20),
		"meson/meson.build":              "project('m')\n",
		"meson/subprojects/z.wrap":       wrap + strings.Repeat("#", 1<<20),
		"modules/.gitmodules":            strings.Repeat("#\n", 1<<19+1),
		"small/CMakeLists.txt":           cmake,
		"small/meson/meson.build":        "project('s')\n" + strings.Repeat("#", 1<<20),
		"small/meson/subprojects/z.wrap": wrap,
	} {
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	code, stdout, stderr := run(t, []string{"scan", "--dry-run", root}, "")
	var payload upload.Payload
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil || code != ExitOK {
		t.Fatalf("exit %d, %v: %s", code, err, stderr)
	}
	rejected, paths := map[string]string{}, []string{}
	for _, l := range payload.Lockfiles {
		paths = append(paths, l.Path)
		for _, p := range l.Packages {
			if p.UncheckedReason == "file-rejected" {
				rejected[l.Path] = l.Ecosystem + " " + p.Name
			}
		}
	}
	want := map[string]string{
		"big/package-lock.json": "npm package-lock.json",
		"sum/package-lock.json": "npm package-lock.json",
		"vcpkg.json":            "Native vcpkg.json",
		"native/CMakeLists.txt": "GIT CMakeLists.txt",
		"meson/meson.build":     "GIT meson.build",
		"modules/.gitmodules":   "GIT .gitmodules",
	}
	if !reflect.DeepEqual(rejected, want) {
		t.Fatalf("rejected %v, want %v", rejected, want)
	}
	if !slices.Contains(paths, "edge/package-lock.json") || !slices.Contains(paths, "small/meson/meson.build") {
		t.Errorf("sent %v", paths)
	}
	for _, want := range []string{
		"big/package-lock.json: not checked: big/package-lock.json is larger than 10 MB, the most the scanner reads.",
		"sum/package-lock.json: not checked: sum/package-lock.json and the files it reads add up to more than 10 MB, the most the scanner reads.",
		"vcpkg.json is larger than 1 MB",
		"native/CMakeLists.txt and the files it reads add up to more than 10 MB",
		"meson/subprojects/z.wrap is larger than 1 MB",
		"modules/.gitmodules: not checked: modules/.gitmodules is larger than 1 MB",
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q: %s", want, stderr)
		}
	}
}

func TestMissingSettingsAndLockfiles(t *testing.T) {
	if code, _, stderr := run(t, []string{"scan", project(t)}, ""); code != ExitUsage || !strings.Contains(stderr, "CVE_MONITOR_URL") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if code, _, stderr := run(t, []string{"scan", "--dry-run", t.TempDir()}, ""); code != ExitUsage || !strings.Contains(stderr, "No lockfiles") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

func TestHelpSaysItIsACLI(t *testing.T) {
	code, _, stderr := run(t, nil, "")
	if code != ExitUsage || !strings.Contains(stderr, "trackmydeps CLI") || !strings.Contains(stderr, "nothing keeps running in the background") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

func project(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func run(t *testing.T, args []string, url string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	env := map[string]string{"CVE_MONITOR_URL": url, "CVE_MONITOR_TOKEN": "cvm_secret"}
	if url == "" {
		env = map[string]string{}
	}
	code := Run(context.Background(), args, Env{
		Getenv: func(k string) string { return env[k] },
		Stdout: &stdout,
		Stderr: &stderr,
		HTTP:   upload.NewHTTPClient(),
		Sleep:  func(time.Duration) {},
	}, Build{Version: "test"})
	return code, stdout.String(), stderr.String()
}

func TestServerDryRunPrintsThePayloadAndSendsNothing(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("--dry-run must not send anything")
	}))
	defer server.Close()

	for _, c := range []struct{ root, path, binary string }{
		{"debian-12", "dpkg#Debian:12", `"binaries": [`},
		{"alpine-3.21", "apk#Alpine:v3.21", `"binaries": [`},
		// A dpkg package on disk without a version is sent as not checked.
		{"ubuntu-24.04-dpkg-states", "dpkg#Ubuntu:24.04:LTS", `"uncheckedReason": "dpkg-no-version"`},
	} {
		code, stdout, stderr := run(t, []string{"server", "--root", filepath.Join("..", "ospkg", "testdata", c.root), "--name", "web-1", "--dry-run"}, server.URL)
		if code != ExitOK {
			t.Fatalf("exit %d: %s", code, stderr)
		}
		for _, want := range []string{`"name": "web-1",`, "\"host\": {\n    \"kernel\": null\n  },", `"path": "` + c.path + `"`, c.binary, `"isDev": null`} {
			if !strings.Contains(stdout, want) {
				t.Errorf("%s: output lacks %q:\n%.600s", c.root, want, stdout)
			}
		}
	}
}

func TestServerReadsKernelAndHostname(t *testing.T) {
	root := osRoot(t)
	writeFile(t, root, "proc/sys/kernel/osrelease", "6.8.0-151-generic\n")
	writeFile(t, root, "etc/hostname", "web-1\n")

	code, stdout, stderr := run(t, []string{"server", "--root", root, "--dry-run"}, "")
	var payload upload.Payload
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil || code != ExitOK {
		t.Fatalf("exit %d, %v: %s %s", code, err, stdout, stderr)
	}
	if payload.Project.Name != "web-1" || payload.Project.Branch != nil || *payload.Host.Kernel != "6.8.0-151-generic" {
		t.Fatalf("got %+v", payload)
	}
	got := payload.Lockfiles[0]
	if got.Path != "dpkg#Ubuntu:24.04:LTS" || got.Ecosystem != "Ubuntu:24.04:LTS" || got.Packages[0].Name != "openssl" ||
		got.Packages[0].Version != "3.0.13-0ubuntu3.16" || strings.Join(got.Packages[0].Binaries, ",") != "libssl3t64,openssl" {
		t.Fatalf("got %+v", got)
	}
}

func TestServerWithoutANameIsAUsageError(t *testing.T) {
	code, _, stderr := run(t, []string{"server", "--root", osRoot(t), "--dry-run"}, "")
	if code != ExitUsage || !strings.Contains(stderr, "pass --name") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

func TestServerSkipsRpmSystems(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("an rpm system sends nothing")
	}))
	defer server.Close()
	root := t.TempDir()
	writeFile(t, root, "etc/os-release", "NAME=\"Rocky Linux\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"\nPRETTY_NAME=\"Rocky Linux 9.4 (Blue Onyx)\"\n")

	for _, args := range [][]string{{"server", "--root", root, "--name", "db-1"}, {"server", "--root", root, "--name", "db-1", "--dry-run"}} {
		code, stdout, stderr := run(t, args, server.URL)
		if code != ExitUsage || stdout != "" || stderr != "skipped: Rocky Linux 9.4 (Blue Onyx) is rpm-based; Red Hat, Rocky, Alma and other rpm distributions are not supported yet. Nothing was sent.\n" {
			t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
		}
	}
}

func TestServerUploadsAndPrintsTheTable(t *testing.T) {
	var sent map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
			t.Error(err)
		}
		_, _ = w.Write([]byte(`{"project":{"id":9,"name":"web-1","url":"https://cve.example.com/projects/9"},"stored":true,"summary":{"critical":0,"high":1,"medium":0,"low":0},
			"findings":[{"lockfilePath":"dpkg#Ubuntu:24.04:LTS","advisoryId":"UBUNTU-CVE-2026-1","package":"openssl","installedVersion":"3.0.13-0ubuntu3.16","fixedVersion":"3.0.13-0ubuntu3.17","priority":"high"}]}`))
	}))
	defer server.Close()
	root := osRoot(t)

	code, stdout, stderr := run(t, []string{"server", "--root", root, "--name", "web-1", "--fail-on", "high"}, server.URL)
	if code != ExitFindings {
		t.Fatalf("exit %d: %s %s", code, stdout, stderr)
	}
	for _, want := range []string{"HIGH (1)", "openssl", "UBUNTU-CVE-2026-1", "web-1: 0 critical, 1 high, 0 medium, 0 low", "Failing: findings at high or above."} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}
	if host, ok := sent["host"].(map[string]any); !ok || host["kernel"] != nil {
		t.Errorf("host.kernel is null without proc: %v", sent["host"])
	}
}

func TestScanPayloadHasNoServerKeys(t *testing.T) {
	_, stdout, _ := run(t, []string{"scan", "--dry-run", project(t)}, "")
	if strings.Contains(stdout, `"host"`) || strings.Contains(stdout, `"binaries"`) {
		t.Fatalf("scan sends server keys:\n%s", stdout)
	}
}

// osRoot is a minimal Ubuntu 24.04 root file system without a host name or kernel.
func osRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeFile(t, root, "etc/os-release", "PRETTY_NAME=\"Ubuntu 24.04.5 LTS\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n")
	writeFile(t, root, "var/lib/dpkg/status", `Package: libssl3t64
Status: install ok installed
Architecture: amd64
Source: openssl
Version: 3.0.13-0ubuntu3.16

Package: openssl
Status: install ok installed
Version: 3.0.13-0ubuntu3.16
`)
	return root
}

func writeFile(t *testing.T, root, name, content string) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A repository whose only dependencies are submodules: the URL and the commit the index pins, nothing else.
func TestSubmodulesAreSentAsTheGitEcosystem(t *testing.T) {
	root := t.TempDir()
	gitmodules, err := os.ReadFile("../submodule/testdata/repo.gitmodules")
	if err != nil {
		t.Fatal(err)
	}
	index, err := os.ReadFile("../submodule/testdata/index-v4")
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{
		".gitmodules": gitmodules,
		".git/index":  index,
		".git/config": []byte("[remote \"origin\"]\n\turl = https://ci-token:secret@gitlab.example.com/acme/firmware.git\n"),
		".git/HEAD":   []byte("ref: refs/heads/main\n"),
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	code, stdout, stderr := run(t, []string{"scan", "--dry-run", root}, "")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	want := `"lockfiles":[{"path":".gitmodules","ecosystem":"GIT","packages":[` +
		`{"name":"https://github.com/madler/zlib","version":"cacf7f1d4e3d44d871b605da3b647f07d718623f","isDev":null,"isDirect":true,"path":"Extern/zlib"},` +
		`{"name":"https://github.com/openssl/openssl","version":"fd78df59b0f656aefe96e39533130454aa957c00","isDev":null,"isDirect":true,"path":"Extern/openssl"}]}]`
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(stdout)); err != nil || !strings.Contains(compact.String(), want) {
		t.Fatalf("%v: %s", err, stdout)
	}

	// Without a checkout (a source archive) nothing says what is pinned: sent as not checked, never left out.
	if err := os.RemoveAll(filepath.Join(root, ".git")); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := run(t, []string{"scan", "--dry-run", root}, ""); code != ExitOK || !strings.Contains(stderr, "no git checkout beside it") || !strings.Contains(stdout, `"file-rejected"`) {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

func TestCMakeDependenciesAreSentAsTheGitEcosystem(t *testing.T) {
	root := t.TempDir()
	files := map[string][]byte{
		".git/config": []byte("[remote \"origin\"]\n\turl = https://gitlab.example.com/acme/robot-arm.git\n"),
		".git/HEAD":   []byte("ref: refs/heads/main\n"),
		".git/index":  []byte("DIRC"),
	}
	for _, name := range []string{"CMakeLists.txt", "cmake/deps.cmake"} {
		content, err := os.ReadFile("../cmake/testdata/scan/" + name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = content
	}
	for name, content := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	code, stdout, stderr := run(t, []string{"scan", "--dry-run", root}, "")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	want := `"lockfiles":[{"path":"CMakeLists.txt","ecosystem":"GIT","packages":[` +
		`{"name":"https://github.com/madler/zlib","version":"v1.2.11","isDev":null,"isDirect":true,"path":"CMakeLists.txt","declaration":"GIT_TAG"},` +
		`{"name":"https://github.com/nlohmann/json","version":"refs/heads/develop","isDev":null,"isDirect":true,"path":"CMakeLists.txt","declaration":"URL"},` +
		`{"name":"https://github.com/fmtlib/fmt","version":"${FMT_TAG}","isDev":null,"isDirect":true,"path":"CMakeLists.txt","declaration":"GIT_TAG","uncheckedReason":"cmake-variable"},` +
		`{"name":"https://github.com/openssl/openssl","version":"openssl-3.0.5","isDev":null,"isDirect":true,"path":"cmake/deps.cmake","declaration":"CPM"},` +
		`{"name":"https://github.com/madler/zlib","version":"v9.9.9","isDev":null,"isDirect":true,"path":"cmake/deps.cmake","declaration":"GIT_TAG"}]}]`
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(stdout)); err != nil || !strings.Contains(compact.String(), want) {
		t.Fatalf("%v: %s", err, stdout)
	}
}

func TestFloatingPinsAndRefReasonsArePrintedButNeverFail(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"project":{"id":3,"name":"robot-arm"},"stored":true,"summary":{"critical":0,"high":0,"medium":0,"low":1},
			"findings":[{"lockfilePath":"CMakeLists.txt","advisoryId":"CVE-2023-45853","package":"https://github.com/madler/zlib.git","installedVersion":"develop","priority":"low","floating":true}],
			"unchecked":[{"lockfilePath":"CMakeLists.txt","package":"https://github.com/madler/zlib.git","version":"v9.9.9","reason":"ref-not-found"},
				{"lockfilePath":"CMakeLists.txt","package":"https://github.com/fmtlib/fmt.git","version":"${FMT_TAG}","reason":"cmake-variable"},
				{"lockfilePath":"CMakeLists.txt","package":"x","version":"","reason":"some-new-reason"}],
			"floating":[{"lockfilePath":"CMakeLists.txt","package":"https://github.com/madler/zlib.git","version":"develop","ref":"branch"},
				{"lockfilePath":"CMakeLists.txt","package":"https://github.com/nlohmann/json","version":"refs/heads/develop","ref":"branch"}]}`))
	}))
	defer server.Close()

	code, stdout, _ := run(t, []string{"scan", "--fail-on", "high", project(t)}, server.URL)
	if code != ExitOK {
		t.Fatalf("exit %d, want %d", code, ExitOK)
	}
	for _, want := range []string{
		"version not determined (tracks branch develop)",
		"\n1 package not checked (the pinned tag or branch no longer exists)\n",
		"\n1 package not checked (the CMake pin comes from a variable known only at build time)\n",
		"\n1 not checked (some-new-reason)\n",
		"\n2 versions not determined (pinned to a branch or HEAD, so the code it builds changes without a project change): madler/zlib (tracks branch develop), nlohmann/json (tracks branch develop)\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}
}

func TestMesonWrapsAreSentAsTheGitEcosystem(t *testing.T) {
	root := t.TempDir()
	src := "../meson/testdata/scan"
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		content, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, rel)), 0o755); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(root, rel), content, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := run(t, []string{"scan", "--dry-run", root}, "")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	// The downloaded zlib checkout's own wrap (subprojects/zlib/subprojects/cf.wrap) is left out.
	want := `"lockfiles":[{"path":"meson.build","ecosystem":"GIT","packages":[` +
		`{"name":"https://github.com/fmtlib/fmt","version":"","isDev":null,"isDirect":true,"path":"subprojects/fmt.wrap","uncheckedReason":"wrap-no-revision"},` +
		`{"name":"https://github.com/nlohmann/json","version":"develop","isDev":null,"isDirect":true,"path":"subprojects/json.wrap"},` +
		`{"name":"libpng","version":"","isDev":null,"isDirect":true,"path":"subprojects/libpng.wrap","uncheckedReason":"wrap-wrapdb"},` +
		`{"name":"https://github.com/openssl/openssl","version":"openssl-3.0.5","isDev":null,"isDirect":true,"path":"subprojects/openssl.wrap"},` +
		`{"name":"https://github.com/madler/zlib","version":"v9.9.9","isDev":null,"isDirect":true,"path":"subprojects/zlib-legacy.wrap"},` +
		`{"name":"https://github.com/zlib-ng/zlib-ng","version":"HEAD","isDev":null,"isDirect":true,"path":"subprojects/zlib-ng.wrap"},` +
		`{"name":"https://github.com/madler/zlib","version":"v1.2.11","isDev":null,"isDirect":true,"path":"subprojects/zlib.wrap"}]}]`
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(stdout)); err != nil || !strings.Contains(compact.String(), want) {
		t.Fatalf("%v: %s", err, stdout)
	}
	if strings.Contains(stdout, "push") {
		t.Errorf("push-url sent: %s", stdout)
	}
}

func TestConanAndVcpkgAreSentAsTheNativeEcosystem(t *testing.T) {
	root := t.TempDir()
	for dst, src := range map[string]string{
		"conanfile.txt":                   "../conan/testdata/edge/txt/conanfile.txt",
		"native/vcpkg.json":               "../vcpkg/testdata/edge/registries/vcpkg.json",
		"native/vcpkg-configuration.json": "../vcpkg/testdata/edge/registries/vcpkg-configuration.json",
	} {
		content, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, dst)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, dst), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	code, stdout, stderr := run(t, []string{"scan", "--dry-run", root}, "")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(stdout)); err != nil {
		t.Fatalf("%v: %s", err, stdout)
	}
	for _, want := range []string{
		`{"path":"conanfile.txt","ecosystem":"Native","packages":[{"name":"zlib","version":"1.2.11","isDev":false,"isDirect":true},` +
			`{"name":"openssl","version":"[\u003e=1.1 \u003c4]","isDev":false,"isDirect":true,"uncheckedReason":"conan-range"},`,
		`{"name":"cmake","version":"3.27.7","isDev":true,"isDirect":true},`,
		`{"path":"native/vcpkg.json","ecosystem":"Native","packages":[` +
			`{"name":"zlib","version":"","isDev":false,"isDirect":true,"baseline":"3426db05b996481ca31e95fff3734cf23e0f51bc"},` +
			`{"name":"beicode","version":"","isDev":false,"isDirect":true,"uncheckedReason":"vcpkg-registry"},` +
			`{"name":"beison-json","version":"","isDev":false,"isDirect":true,"uncheckedReason":"vcpkg-registry"},` +
			`{"name":"sqlite3","version":"\u003e=3.40.0","isDev":false,"isDirect":true,"baseline":"3426db05b996481ca31e95fff3734cf23e0f51bc"}]}`,
	} {
		if !strings.Contains(compact.String(), want) {
			t.Errorf("payload lacks %s:\n%s", want, compact.String())
		}
	}
}

// vcpkg's installed DLL is reported once, by the manifest, when the manifest resolves its versions; without a
// baseline the DLL is walked too, so zlib still gets a checked version.
func TestVcpkgInstalledLibrariesAreReportedByTheManifestOnlyWhenItResolves(t *testing.T) {
	dll, err := os.ReadFile("../binlib/testdata/pe/zlib1.dll")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		manifest string
		want     []string
		unwanted string
	}{
		{
			`{"dependencies": ["zlib"], "builtin-baseline": "3426db05b996481ca31e95fff3734cf23e0f51bc"}`,
			[]string{`"lockfiles":[{"path":"vcpkg.json","ecosystem":"Native","packages":[{"name":"zlib","version":"","isDev":false,"isDirect":true,"baseline":"3426db05b996481ca31e95fff3734cf23e0f51bc"}]}]`},
			"zlib1.dll",
		},
		{
			`{"dependencies": ["zlib"]}`,
			[]string{
				`{"path":"vcpkg.json","ecosystem":"Native","packages":[{"name":"zlib","version":"","isDev":false,"isDirect":true,"uncheckedReason":"vcpkg-no-baseline"}]}`,
				`{"path":"vcpkg_installed/x64-windows/bin#Native","ecosystem":"Native","packages":[{"name":"zlib","version":"1.3.1"`,
			},
			"",
		},
	} {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "vcpkg_installed/x64-windows/bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		for name, content := range map[string][]byte{"vcpkg.json": []byte(c.manifest), "vcpkg_installed/x64-windows/bin/zlib1.dll": dll} {
			if err := os.WriteFile(filepath.Join(root, name), content, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		code, stdout, stderr := run(t, []string{"scan", "--dry-run", root}, "")
		if code != ExitOK {
			t.Fatalf("exit %d: %s", code, stderr)
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, []byte(stdout)); err != nil {
			t.Fatalf("%v: %s", err, stdout)
		}
		for _, w := range c.want {
			if !strings.Contains(compact.String(), w) {
				t.Errorf("%s: payload lacks %s:\n%s", c.manifest, w, compact.String())
			}
		}
		if c.unwanted != "" && strings.Contains(compact.String(), c.unwanted) {
			t.Errorf("%s: payload has %s:\n%s", c.manifest, c.unwanted, compact.String())
		}
	}
}

// TestPrebuiltLibrariesAreSentAsTheNativeEcosystem: the libraries of internal/binlib/testdata (real/ and synthetic/) in
// Extern/lib give one Native lockfile, pinned in testdata/prebuilt-payload.json; the engine's and the web app's
// tests read their packages from a copy of it. UPDATE_GOLDEN=1 rewrites it (review the diff).
func TestPrebuiltLibrariesAreSentAsTheNativeEcosystem(t *testing.T) {
	root := t.TempDir()
	files, err := filepath.Glob("../binlib/testdata/[rs]*/*.*") // real/ and synthetic/
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "Extern/lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		content, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "Extern/lib", filepath.Base(file)), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	inhouse := "!<arch>\nreadme.txt/     0           0     0     644     6         `\nhello\n"
	if err := os.WriteFile(filepath.Join(root, "Extern/lib/libinhouse.a"), []byte(inhouse), 0o644); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := run(t, []string{"scan", "--dry-run", root}, "")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var payload upload.Payload
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil || len(payload.Lockfiles) != 1 {
		t.Fatalf("%v: %s", err, stdout)
	}
	got, _ := json.MarshalIndent(payload.Lockfiles[0], "", "  ")
	got = append(got, '\n')
	const golden = "testdata/prebuilt-payload.json"
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%v: payload differs from %s:\n%s", err, golden, got)
	}
}

func TestEstimatedVersionsAndUnrecognizedBinariesArePrintedButNeverFail(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"project":{"id":3,"name":"game-server"},"stored":true,"summary":{"critical":0,"high":1,"medium":0,"low":0},
			"findings":[{"lockfilePath":"Extern/lib#Native","advisoryId":"NVD-CVE-2014-4607","package":"lzo","installedVersion":"1.08","priority":"high","estimated":"strong"}],
			"unchecked":[{"lockfilePath":"Extern/lib#Native","package":"freetype","version":"","reason":"binary-no-version"}],
			"unrecognized":[{"lockfilePath":"Extern/lib#Native","package":"libinhouse.a"},{"lockfilePath":"Extern/lib#Native","package":"libspeed.a"}]}`))
	}))
	defer server.Close()

	code, stdout, _ := run(t, []string{"scan", project(t)}, server.URL)
	if code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{
		"1.08 (estimated)",
		"\n1 package not checked (a prebuilt library whose version nothing in it names)\n",
		"\n2 unrecognized binaries, no known library matches (in-house or not supported yet): libinhouse.a, libspeed.a\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}
}

func TestMessagesEscapeControlCharactersInTreePaths(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "x\x1b]0;PWNED\a\n::warning::y/package-lock.json", "{")

	code, _, stderr := run(t, []string{"scan", "--dry-run", root}, "")
	if code != ExitOK || !strings.Contains(stderr, "x?]0;PWNED??::warning::y/package-lock.json: ") {
		t.Fatalf("exit %d: %q", code, stderr)
	}
	if strings.ContainsAny(stderr, "\x1b\a") || strings.Contains(stderr, "\n::warning::") {
		t.Fatalf("a path printed its control characters: %q", stderr)
	}
}

// A "-r" include or a manifest that links out of the scanned directory is not read: nothing of it is sent, and the
// CLI says which file it skipped.
func TestLinksOutOfTheDirectoryAreSkippedWithANote(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "token")
	writeFile(t, filepath.Dir(secret), "token", "ghp_secret\n")
	root := project(t)
	writeFile(t, root, "requirements.txt", "-r extra.txt\nrequests==2.31.0\n")
	for _, link := range []string{"extra.txt", "package.json"} {
		if err := os.Symlink(secret, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}

	code, stdout, stderr := run(t, []string{"scan", "--dry-run", root}, "")
	if code != ExitOK || strings.Contains(stdout, "ghp_secret") || !strings.Contains(stdout, `"requests"`) {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	for _, want := range []string{
		"package-lock.json: package.json is a link out of the scanned directory, not read.\n",
		"requirements.txt: extra.txt is a link out of the scanned directory, not read.\n",
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q: %s", want, stderr)
		}
	}
}
