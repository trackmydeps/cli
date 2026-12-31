# TrackMyDeps CLI

`cve-monitor` reads the lockfiles of a project on your machine, in CI or on a server (or the installed OS packages of
a server, see [Servers](#servers)), and sends only the list of installed packages to your trackmydeps. TrackMyDeps matches them against known vulnerabilities, stores the result
like any other scan (history, alerts, daily digest) and answers with prioritized findings, which the CLI prints
and can fail the build on.

## It's not an agent, it's a CLI

Run it once, or in CI. Nothing runs in the background, nothing needs updating.

- One static binary (or the container image built from it). It starts, reads the lockfiles, sends one upload, prints
  the result and exits. No daemon, no service, nothing left running.
- The main use is a CI job with the Docker image (examples below). The cron line further down is only an option for
  servers without CI.
- It is deliberately simple: it only lists your packages. Vulnerabilities are matched by TrackMyDeps, so an old
  version still catches every new CVE. You need a newer one only for a new lockfile format.
- See exactly what it would send, without a token and without sending anything:

  ```sh
  cve-monitor scan --dry-run
  ```

Supported lockfiles, anywhere in the directory tree:

| Ecosystem | Files |
|---|---|
| npm | `package-lock.json` (v2 and v3), `yarn.lock` (classic and berry), `pnpm-lock.yaml` (v6 and v9) |
| Packagist | `composer.lock` |
| PyPI | `requirements*.txt` and `requirements/*.txt` (exact `==` pins; other names are sent without a version and reported unchecked; see [requirements files](#requirements-files)), `poetry.lock`, `uv.lock`, `Pipfile.lock` |
| Go | `go.mod` beside `go.sum` (the toolchain is sent as `stdlib`) |
| crates.io | `Cargo.lock` |
| RubyGems | `Gemfile.lock` |
| NuGet | `packages.lock.json` |
| Maven | `gradle.lockfile` (a `pom.xml` or Gradle build without one isn't supported yet) |
| Git submodules (C/C++ and others) | `.gitmodules` with a git checkout (the pinned commits come from `.git/index`) |
| CMake dependencies (C/C++) | the topmost `CMakeLists.txt` with every `CMakeLists.txt` and `*.cmake` below it: `FetchContent_Declare`, `ExternalProject_Add`, `CPMAddPackage` (git repositories and GitHub/GitLab archives) |
| Meson subprojects (C/C++) | the topmost `meson.build` with every `subprojects/*.wrap` below it: `[wrap-git]` (`[wrap-file]`, WrapDB, `[wrap-hg]` and `[wrap-svn]` are reported as not supported yet) |
| Prebuilt C/C++ libraries | `*.a`, `*.lib`, `*.so`, `*.so.N`, `*.dll`, `*.exe` that are an ar archive, ELF or PE: the library and version read from their strings, symbols and version resource (see [Prebuilt libraries](#prebuilt-libraries)) |

Dependency, environment and build folders are skipped: `.git`, `node_modules`, `vendor`, `.venv`, `venv`,
`__pycache__`, `.tox`, `site-packages`, `target`, `bin`, `obj`, `build`, `.gradle`, `_deps`, `cmake-build-*`. Manifests read beside a lockfile
for dev and direct flags: `composer.json`, `package.json`, `pyproject.toml`, `Pipfile`, `Cargo.toml`. Nothing is read
through a link out of the scanned directory: a manifest that is one is skipped with a message, a lockfile or `-r` include
is reported as not checked. Only the git metadata is read where `.git` points (a worktree's git directory), and from it only the
origin, the branch and a commit id are sent. Prebuilt
libraries are looked for in the whole tree, `vendor` and `bin` included; skipped there, in any letter case: `.git`,
`.hg`, `.svn`, `node_modules`, `.venv`, `venv`, `__pycache__`, `.tox`, `site-packages`, `target`, `obj`, `build`,
`.gradle`, `_deps`, `cmake-build-*`.

## Check before you trust: `--dry-run`

```sh
cve-monitor scan --dry-run
```

prints exactly the JSON the CLI would send, and sends nothing. It needs no token. Read it before you give the
CLI one.

## What is sent

One upload per run, `POST <CVE_MONITOR_URL>/api/agent/uploads`, with this body and nothing else. The server queues
the scan and answers with an id; the CLI then asks `GET /api/agent/uploads/<id>` every few seconds (sending nothing
but the token) until the findings are ready, at most `--timeout` (default 10 minutes; the scan still finishes on the
server and shows in the dashboard). A TrackMyDeps server without that route (404) gets the same body at `POST /api/agent/scans`, which
answers in the request.

```json
{
  "project": { "name": "gitlab.example.com/acme/shop", "branch": "main", "commit": "4f0f456…" },
  "lockfiles": [
    {
      "path": "web/frontend/package-lock.json",
      "ecosystem": "npm",
      "packages": [
        { "name": "lodash", "version": "4.17.21", "isDev": false, "isDirect": true }
      ]
    }
  ]
}
```

- `project.name`: `--project`, else `project` in `.cvemonitor.yml`, else the `origin` git remote as
  `host/group/repo` (credentials in the URL are dropped), else the directory name. Uploads with the same name
  update the same project in trackmydeps.
- `project.branch`, `project.commit`: from CI variables (`GITHUB_HEAD_REF`/`GITHUB_REF_NAME` and `GITHUB_SHA`,
  `CI_COMMIT_REF_NAME` and `CI_COMMIT_SHA`), else read from `.git`; `null` when unknown.
- User names, passwords, tokens and query strings in URLs are removed from everything that is sent or printed: git
  remotes, git dependencies, `.gitmodules`, `name @ https://…` requirements, lockfile versions. A repository on your
  machine (`/home/you/lib`, `file:///…`) is sent as its last folder name only, with `uncheckedReason` `git-local-path`.
- A file that can't be read (damaged, empty, a symbolic link, not UTF-8, a Git LFS pointer, too large) is sent as one
  entry with its file name and `uncheckedReason` `file-rejected`, never left out, and the run exits 2.
- `lockfiles[].path`: relative to the scanned directory. `ecosystem`: `npm`, `Packagist`, `PyPI`, `Go`, `crates.io`,
  `RubyGems`, `NuGet`, `Maven`, `GIT` or `Native` (C/C++ libraries). A `version` is empty for an unpinned requirements line. A `GIT` package's
  `name` is its repository's one name, the server's lookup key: lower case, scp-like `git@host:path` and any scheme
  as `https://host/path`, credentials, port and a trailing `.git` and slashes dropped (`https://github.com/madler/zlib`).
- Git submodules: a `.gitmodules` is sent as `{"path": ".gitmodules", "ecosystem": "GIT"}` with one package per
  submodule the git index pins (for one without a git checkout beside it, see [Exit codes](#exit-codes)): `name` is the submodule's URL as its repository name (credentials dropped, a relative
  URL resolved against `origin`), `version` the full commit SHA, `path` where it is checked out (relative to the
  `.gitmodules`, for the dashboard's `git -C <path>` upgrade command). Read from `.git/index`, no git binary needed. When the
  commit is a release tag of the upstream repository, the table shows the tag (`OpenSSL_1_1_1k`) and the tag to move to
  ("(release status not checked)" when GitHub's release list couldn't be refreshed for a week, "none (release status
  not checked)" when there is none). A submodule whose OSV or fork lookup
  failed is counted as not checked with the reason, scan again later.
- CMake dependencies: a CMake project is sent as `{"path": "CMakeLists.txt", "ecosystem": "GIT"}` (its topmost
  `CMakeLists.txt`) with one package per declared dependency: `name` the repository name (credentials dropped, a
  relative URL resolved against `origin`; an archive URL becomes its GitHub or GitLab repository), `version` the
  `GIT_TAG` as written (a tag, a branch, `HEAD` without one, or a commit; the server resolves refs to commits), `path`
  the declaring file relative to that `CMakeLists.txt`, `declaration` what pins it (`GIT_TAG`, `URL` or `CPM`, for the
  dashboard's upgrade hint). A `${VAR}` resolves when exactly one literal `set()` names it outside any block. A
  declaration that can't be read without building carries `uncheckedReason` (`cmake-variable`, `cmake-archive-url`,
  `cmake-not-git`, `cmake-relative-url`) and is counted as not checked, never clean. A pin to a branch or `HEAD` has no
  version to check ("version not determined (tracks branch main)"): the table marks it and a line after it lists
  them, never as clean; it never fails the build.
- Meson subprojects: a Meson project is sent as `{"path": "meson.build", "ecosystem": "GIT"}` (its topmost
  `meson.build`, when a `subprojects/*.wrap` lies below it) with one package per subproject: `name` the `[wrap-git]`
  `url` as its repository name (`push-url` is never read), `version` its `revision` as written (`head` sent as `HEAD`, a
  full commit lowercased), `path` the wrap relative to that `meson.build`. The main project's wrap wins over one with
  the same name deeper down, and wraps inside a subproject's own checkout folder (what Meson downloads) are left
  out. A wrap that can't be checked is sent with an empty `version` and `uncheckedReason`: `wrap-no-revision`,
  `wrap-malformed`, `wrap-local-url`, `wrap-redirect`, or not supported yet (`wrap-wrapdb`, `wrap-file`,
  `wrap-not-git`); it is counted as not checked, never clean.
- Prebuilt libraries: one entry per folder holding them, `{"path": "Extern/lib#Native", "ecosystem": "Native",
  "toolchains": ["GCC 16.2.0"]}` (`.#Native` for the scanned folder itself), one package per library found: `name`
  the library (`lzo`, `openssl`, `zlib-ng`), `version` as read from the binary, `path` the file in that folder,
  `evidence` (`strong`, `medium` or `weak`) and `evidenceSources`, at most four labels of where it was read
  (`lzo_util.c.o: "1.08"`, `lzo_version() = 0x1080`): the object's file name and the matched version text, never
  other strings, build paths or the file's bytes. `toolchains` are the compilers the objects name (their `.comment`),
  version only. Without a version a package is sent with an empty `version` and `uncheckedReason`
  (`binary-no-version`, `binary-version-conflict`; a file no known library matches: `binary-unknown`, named by its
  file name). A `vcpkg_installed/` folder (Conan's `full_deploy/` or `direct_deploy/`) is not walked when a
  `vcpkg.json` (a Conan recipe or lock) in its folder or above already reports its libraries; a `vcpkg.json` counts
  only when every dependency gets a version (a baseline or an override), otherwise the DLLs are still read.
- Conan: one entry per folder, `{"path": "conan.lock", "ecosystem": "Native"}`: its `conan.lock` when there is one
  (exact versions, transitive ones too, `isDirect` `null`), else `conanfile.py`, else `conanfile.txt` (a
  `test_package` folder's recipe is skipped). `name` and `version` from each `name/version` reference (user, channel
  and revision dropped); `tool_requires`, `build_requires` and `test_requires` are `isDev`. `conanfile.py` is read, never
  run: only plain string requirements; a computed one (an f-string, a variable) is sent with `uncheckedReason`
  `conan-dynamic`, a version range as written with `conan-range`, an unreadable line or lock with `conan-malformed`.
- vcpkg: `{"path": "vcpkg.json", "ecosystem": "Native"}` (not a port's own manifest beside its `portfile.cmake`,
  nothing under `vcpkg_installed/`) with its direct dependencies (`"host": true` ones are
  `isDev`): an override's version (`#port-version` dropped), else `baseline`, the microsoft/vcpkg commit the server
  reads the version from (`builtin-baseline`, or the default registry's in `vcpkg-configuration.json`), with `version`
  `">=X"` for a `version>=` minimum, else empty. Without a baseline `uncheckedReason` is `vcpkg-no-baseline`, from
  another registry `vcpkg-registry`, an unreadable manifest `vcpkg-malformed`. A Conan or vcpkg library the server
  has no NVD product for is listed after the table as "without an advisory source", never as clean or not clean.
- `packages[]`: name and version of each installed package. `isDev` (only needed for development) and `isDirect`
  (listed in your manifest, not pulled in by another package) are worked out locally from `package.json` or
  `composer.json`; `null` when the lockfile can't tell. `informational` (sent only when `true`): Go's `stdlib` read
  from the `go` directive, only a minimum version; its findings stay low and never alert. A `go.mod` below `go 1.17`
  (or without a `go` directive) lists only the modules the project requires itself: one more entry, `transitive
  modules` with an empty `version` and `uncheckedReason` `go-mod-incomplete`, stands for the rest, so the result
  never reads clean.

`cve-monitor server` sends the same body with OS packages instead of lockfiles, plus a `host` key:

```json
{
  "project": { "name": "web-1", "branch": null, "commit": null },
  "host": { "kernel": "6.8.0-151-generic" },
  "lockfiles": [
    {
      "path": "dpkg#Ubuntu:24.04:LTS",
      "ecosystem": "Ubuntu:24.04:LTS",
      "packages": [
        { "name": "openssl", "version": "3.0.13-0ubuntu3.16", "isDev": null, "isDirect": null, "binaries": ["libssl3t64"] }
      ]
    }
  ]
}
```

- `project.name`: `--name`, else the host name (see [Servers](#servers)).
- `host.kernel`: the running kernel version (what `uname -r` prints), `null` for an image's file system.
- `lockfiles[]`: one entry, `dpkg#<release>` or `apk#<release>`. Each package is a source package (Alpine: origin)
  with its version and the installed binary packages built from it in `binaries`. A dpkg package on disk without a
  version (an interrupted install) is sent with an empty `version` and `uncheckedReason` `dpkg-no-version`.

### Requirements files

Only lines that are valid requirements in full are used; of each, the package name and an exact version are sent. pip's
options (`--index-url`, `--hash`, `-e`, `-c`, …) are understood and never sent.

- `-r` follows `.txt` and `.in` files inside the scanned directory, never hidden files such as `.env`. One that is missing
  or can't be read is reported by file and line (`include-unreadable`, exit 2).
- In an included file, a name without a version (`django`) isn't sent, because any word in a text file would look like
  one. It is reported by file and line (`requirement-unpinned`), like every unpinned requirement, and never fails the run.
- A line that is neither a requirement nor an option is reported by file and line (`requirement-unreadable`, exit 2). Its
  text is never sent or printed.

## Prebuilt libraries

Static archives, shared libraries and DLLs checked into a repository (`Extern/lib/libcrypto.a`) are read on your
machine: the CLI parses the ar archive and each object (ELF or COFF) itself, without `strings`, `nm` or `objdump`.
Which library a file is and which version it holds come from the table `internal/binlib/libraries.json`, never from
the file name (`liblzo2.a` can hold LZO 1.08):

- `strong`: two kinds of source agree, for example the version string and the function that returns the version
  number (`OpenSSL 3.5.9 29 Sep 2026` and `OpenSSL_version_num() = 0x30500090`);
- `medium`: one specific source, a versioned string (`Lua 5.0.3`) or a header in the tree (`freetype/freetype.h`);
- `weak`: only a bare number (`1.6.0` in the object defining `ZSTD_versionString`): listed, never alerted.

A DLL or executable without such a string is named by its version resource (VERSIONINFO): the table's ProductName
or OriginalFilename (`FreeType`, `The OpenSSL Toolkit`), the version from ProductVersion or FileVersion (`2, 30, 10,
0` is sent as `2.30.10`), labelled `freetype.dll: ProductVersion "2.13.3"`. A string or function in the binary wins
over the resource; the resource beside it makes the version `strong`, alone it is `medium`. An executable (`.exe`) is
read only when its version resource names a library of the table (`python.exe`, `openssl.exe`): the CLI reads its
headers and that resource first, and any other executable (your own tools) is skipped without counting toward the
2,000 binaries a scan reads. A library linked statically into another executable (zlib inside `zstd.exe`) is
therefore not found.

Findings of prebuilt libraries are marked "(estimated)". A library whose version nothing names (FreeType without its
header, argon2, libmd) or whose sources disagree is reported as not checked; a file no known library matches (your
own libraries) is listed as unrecognized, not as a failed check. Supported: LZO, OpenSSL, zlib, zlib-ng, zstd,
MariaDB Connector/C, Lua, LuaJIT, FreeType, SDL, Python, argon2, libmd and a vendored libstdc++/libgcc; a new library
is one entry in the table.

Never sent by `scan`: file contents, your manifests, environment variables, host names, user names or anything
else. In server mode the host name (as the project name) and the running kernel version are sent; nothing else
about the host.
The request carries the token in `Authorization` and `User-Agent: trackmydeps-cli/<version>`.

**No telemetry.** The CLI talks to the URL you configure and to nothing else. It must be `https://` (plain `http://` works only
for `localhost`, `127.0.0.0/8` and `::1`), its certificate is always verified, and redirects are never followed, so the
token can't end up at another address.

## Install

- **Container image:** `ghcr.io/trackmydeps/cli`, public, for amd64 and arm64. `:0.5.1` is a release, `:latest` the newest
  one. It has no shell and runs as an unprivileged user (uid 65532). `:0.5.1-debug` and `:debug` add busybox, for CI
  systems that start a shell inside the image (GitLab CI).
- **Binaries:** Linux, macOS and Windows, amd64 and arm64, on the
  [releases page](https://github.com/trackmydeps/cli/releases).
- **From source** (Go 1.27.5 or newer): `go install github.com/trackmydeps/cli/cmd/cve-monitor@latest`, or in a clone
  `make build` (needs only Docker) or `docker build -t trackmydeps-cli .`.

### Verify what you run

Images and `checksums.txt` are signed by this repository's release workflow with
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/), without a key to trust:

```sh
cosign verify ghcr.io/trackmydeps/cli:0.5.1 \
  --certificate-identity-regexp '^https://github\.com/trackmydeps/cli/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/trackmydeps/cli/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing checksums.txt
```

`gh attestation verify oci://ghcr.io/trackmydeps/cli:0.5.1 --repo trackmydeps/cli` shows the commit an image was built
from. To always run the same image, pin its digest: `ghcr.io/trackmydeps/cli@sha256:…`.

## Use

Create a token in TrackMyDeps under **Settings, API tokens** (owners only). Then:

```sh
export CVE_MONITOR_URL=https://trackmydeps.com
export CVE_MONITOR_TOKEN=cvm_…        # keep it in your CI's secret store
cve-monitor scan                      # the current directory
cve-monitor scan --fail-on high path/to/project
```

The token is read from the environment only. Set it from a file or your CI's secret store rather than typing it into a
command, which your shell remembers.

With Docker, give the container nothing but the directory to read:

```sh
docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  -v "$PWD:/src:ro" --env-file trackmydeps.env \
  ghcr.io/trackmydeps/cli scan --fail-on high
```

`trackmydeps.env` (`chmod 600`, never committed) holds the two `CVE_MONITOR_` lines. The project is named after the git
remote; in a directory without one, mounted at a generic path such as `/src`, pass `--project`.

### Flags

| Flag | Meaning |
|---|---|
| `--dry-run` | Print the JSON that would be sent; send nothing. |
| `--fail-on <priority>` | Exit 1 when a finding has this priority or a higher one: `critical`, `high`, `medium`, `low` or `none` (default). Ignored and informational findings (Go stdlib from the `go` directive, OS packages without a distro fix) never fail the build. What the server couldn't check is listed, and the summary line says the check is incomplete; see [Exit codes](#exit-codes) for when that fails the run. |
| `--format table\|json` | `table` (default) groups findings by priority; `json` prints the server's answer. |
| `--project <name>` | Project name in trackmydeps. |
| `--ignore <path>` | Leave out a path (and everything below it); repeatable. |
| `--timeout <duration>` | How long to wait for the findings, and for a rate limit to pass (default `10m`, e.g. `30m`). Past it the run exits 3; the scan still finishes on the server. `server` takes it too. |

### `.cvemonitor.yml`

Optional, in the scanned directory. Flags win over it.

```yaml
project: acme/shop
ignore:
  - tests/fixtures
  - examples
failOn: critical
```

It is a regular file of at most 64 KB. The CLI prints the project name and the ignored paths it takes from it, since
whoever can change the file can leave a folder out of the check.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Checked; nothing at or above `--fail-on`. |
| 1 | Findings at or above `--fail-on`. |
| 2 | Something has to change first: a usage or configuration error, a system `server` doesn't cover, an upload the server refused (e.g. the project limit), a file that couldn't be read, or a limit that was reached (`…-capped`). |
| 3 | No complete result this time, so run it again: a network or server error after 3 retries, a rate limit longer than `--timeout`, findings not ready within it, an answer that isn't a scan result (a redirect, a login page), a lookup that failed on the server, or output that couldn't be written. |
| 4 | The token was refused: invalid, revoked or expired. |
| 130, 143 | Stopped by Ctrl+C or SIGTERM. There is no result. |

When several apply, 2 wins over 3, and 3 over 1. So 0 and 1 always mean that every file was read and every lookup answered.
**The findings are printed whatever the exit code is**, followed by one `Failing:` line per reason (on stderr with
`--format json`). If your pipeline tolerates 3, look at the output too: findings may be hidden behind it.

These are listed as not checked and never fail the run on their own: a package without an exact version, a dependency
that can't be determined without building the project, a `.gitmodules` in a subdirectory without its `.git` (a vendored library),
a repository without a public advisory source, a kernel the server
has no advisory data for, a running kernel that isn't among the installed packages, and a package name apt or apk would
refuse. The summary line then reads "0 critical, …, but the check is INCOMPLETE: 2 not checked, listed below".

A `.gitmodules` in the scanned directory itself does fail the run (exit 2) when there is no git checkout beside it, as in a
container the repository was copied into without `.git`: then none of the project's submodules can be checked.

A rate limit (429) is waited for as long as the server asks when that fits in `--timeout`; otherwise the run exits 3 at
once and says how long the wait would be.

## CI examples

GitHub Actions, with the token as the secret `CVE_MONITOR_TOKEN`:

```yaml
on: [push]
permissions:
  contents: read
jobs:
  trackmydeps:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - run: >
          docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges
          -v "$PWD:/src:ro" -e CVE_MONITOR_URL -e CVE_MONITOR_TOKEN
          -e GITHUB_HEAD_REF -e GITHUB_REF_NAME -e GITHUB_SHA
          ghcr.io/trackmydeps/cli:0.5.1 scan --fail-on critical
        env:
          CVE_MONITOR_URL: https://trackmydeps.com
          CVE_MONITOR_TOKEN: ${{ secrets.CVE_MONITOR_TOKEN }}
```

GitLab CI, with `CVE_MONITOR_TOKEN` as a masked CI/CD variable. GitLab starts a shell in the image, hence `-debug`:

```yaml
trackmydeps:
  image:
    name: ghcr.io/trackmydeps/cli:0.5.1-debug
    entrypoint: [""]
  variables:
    CVE_MONITOR_URL: https://trackmydeps.com
  script:
    - cve-monitor scan --fail-on critical
```

Cron on a server without CI, with the settings in `/etc/trackmydeps.env` (`chmod 600`):

```
0 6 * * * docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges -v /srv/app:/src:ro --env-file /etc/trackmydeps.env ghcr.io/trackmydeps/cli scan --project acme/shop
```

## Servers

`cve-monitor server` checks the OS packages of a machine: Debian 12 and 13, Ubuntu 22.04, 24.04 and 26.04 LTS, and
Alpine. Like `scan`, it runs once, sends one request, prints the findings and exits. There is no daemon: run it from
cron or CI.

It reads, under `--root`:

- `/etc/os-release` (else `/usr/lib/os-release`) for the release. A release is never guessed: other distributions
  and releases are skipped with a message and exit code 2. rpm distributions (Red Hat, Rocky, Alma, Fedora, Amazon
  Linux, SUSE) are skipped too: "Red Hat, Rocky, Alma and other rpm distributions are not supported yet".
- `/var/lib/dpkg/status` (Debian, Ubuntu) or `/lib/apk/db/installed` (Alpine) for the installed packages. Every dpkg
  package whose files are on disk counts, whatever is wanted for it (selected for removal, on hold) and whatever an
  interrupted or failed apt run left it in (unpacked, half-configured, ...); only `not-installed` and `config-files`
  (removed, configuration kept) are skipped.
- `/etc/hostname` for the project name, and `/proc/sys/kernel/osrelease` for the running kernel.

```sh
cve-monitor server --dry-run          # see what would be sent
cve-monitor server --fail-on critical
```

| Flag | Meaning |
|---|---|
| `--root <path>` | Root file system to read (default `/`): a mounted host or an image's exported file system. |
| `--name <name>` | Project name in trackmydeps. Default: the first line of `<root>/etc/hostname`, else (only with `--root /`) the machine's host name. Without either, pass `--name`. |
| `--dry-run` | Print the JSON that would be sent; send nothing. |
| `--fail-on <priority>` | As for `scan`. Distro findings without a fix are informational and never fail it. |
| `--format table\|json` | As for `scan`. |

`.cvemonitor.yml` is not read in server mode, and there is no `--ignore`.

With the container image, mount only the files it reads. A script for `/etc/cron.daily/trackmydeps` (`chmod 755`), with
the settings in `/etc/trackmydeps.env` (`chmod 600`):

```sh
#!/bin/sh
exec docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  -v /etc/os-release:/host/etc/os-release:ro \
  -v /etc/hostname:/host/etc/hostname:ro \
  -v /proc/sys/kernel/osrelease:/host/proc/sys/kernel/osrelease:ro \
  -v /var/lib/dpkg/status:/host/var/lib/dpkg/status:ro \
  --env-file /etc/trackmydeps.env ghcr.io/trackmydeps/cli server --root /host
```

On Alpine the last file is `/lib/apk/db/installed`. Mounting the whole root file system (`-v /:/host:ro`) works too, but
shows the container every world-readable file of the machine.

Optional, a CI job that checks the image it built (the image's file system has no running kernel, so `host.kernel`
is `null`):

```sh
docker build -t shop:latest .
mkdir rootfs && docker export "$(docker create shop:latest)" | tar -x -C rootfs
docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges -v "$PWD/rootfs:/rootfs:ro" -e CVE_MONITOR_URL -e CVE_MONITOR_TOKEN \
  ghcr.io/trackmydeps/cli server --root /rootfs --name acme/shop-image --fail-on critical
```

With the binary instead of the image: `cve-monitor server --root rootfs --name acme/shop-image`.

## Library

`pkg/lockfile` is the parser on its own: `lockfile.Parse(filename, content, manifest)` returns the packages of one
lockfile. Its output is checked byte for byte against the TrackMyDeps engine (`pkg/lockfile/testdata`).

## License

Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE); what the binary contains: [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES). Contributions: [CONTRIBUTING.md](CONTRIBUTING.md). Security issues:
[SECURITY.md](SECURITY.md).
