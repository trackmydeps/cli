# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.1] - Unreleased

The first public release: source on GitHub, images on ghcr.io.

### Behavior changes

A pipeline that passed with 0.5.0 can fail with 0.5.1, because something in it was never checked. What to do:

- **HTTPS only.** `CVE_MONITOR_URL` must be `https://`, without a user name, query or fragment. Plain `http://` works only for
  `localhost`, `127.0.0.0/8` and `::1`. Set the `https://` address.
- **Redirects are errors** (exit 3). Set `CVE_MONITOR_URL` to the final address.
- **Exit 2 is new for files that couldn't be read:** lockfiles that are symbolic links, empty, damaged, not UTF-8 or Git LFS
  pointers; `-r` includes that are missing or aren't `.txt` or `.in` files; a `.gitmodules` in the root of the scanned
  directory without a git checkout beside it; prebuilt libraries that are damaged, over 512 MB or Git LFS pointers; and for
  limits (`…-capped`). Fix the file, run `git lfs pull`, or leave it out with `--ignore`.
- **Vendored libraries with a `.gitmodules` of their own** but no `.git` are listed as not checked and don't fail the run. In
  0.5.0 they were left out with a note on stderr only.
- **One unreadable lockfile no longer stops the run:** the others are checked and reported, then it exits 2.
- **Exit 3 is new for incomplete results:** an answer that isn't a scan result, a lookup that failed on the server, output
  that couldn't be written. Run it again.
- **Exit 1 is new for findings with a priority this version doesn't know:** they count as critical.
- **Exit 130 and 143** when interrupted.
- **When several apply,** 2 wins over 3, and 3 over 1. The findings are printed in every case.
- **Rate limits:** a 429 is waited for as long as the server's `Retry-After` says when that fits in `--timeout`, instead of
  three quick retries; otherwise the run exits 3 and says how long the wait would be.
- **Only the current upload API:** a server without `POST /api/agent/uploads` (404) is an error, exit 2, instead of a second
  try at the old `POST /api/agent/scans`. Check the address, or update a server of your own. A 410 says to update the CLI.
- **Requirements files:** only valid requirement lines are sent. Invalid ones are listed by file and line number, never by
  their text, and exit 2. Names without a version in an included file are listed the same way and don't fail the run.
- **`--project` is required** when the only name is a generic folder such as `/src` in a container without a git remote.
- **`.cvemonitor.yml`** must be a regular file of at most 64 KB.
- **New names:** the image is `ghcr.io/trackmydeps/cli`, the Go module `github.com/trackmydeps/cli`, the user agent
  `trackmydeps-cli/<version>`. The default image has no shell any more: GitLab CI needs `:debug`.

### Added

- The summary line says "but the check is INCOMPLETE" and how much wasn't checked, instead of the counts alone.
- Explanations for what the server couldn't check on a machine: a kernel without advisory data, a running kernel that isn't
  installed, a package name apt or apk would refuse. They don't change the exit code.
- Signed images and checksums, SBOM and provenance; licenses of the included software in the archives and images.

### Security

- User names, passwords, tokens and queries in URLs are removed from everything that is sent or printed, also from
  addresses without a scheme (`token@host/a`, `host/a?token=x`).
- A repository on the local disk is sent as its folder's name, not its full path.
- `-r` in a requirements file could send lines of another file (`-r .env`) as package names.
- The token and the inventory could follow a redirect, also from `https` to `http`.
- Crafted `go.mod`, git index and ELF files stopped the whole scan; they are reported as not checked.
- Azure Pipelines and GitHub commands (`##vso[`, `##[`) in names and paths are neutralized anywhere in a line.
- An error in `.cvemonitor.yml` no longer quotes the file.
- Built with Go 1.27.5 (0.5.0 allowed Go 1.24, which gets no security fixes).

### Changed

- The license is Apache-2.0 (0.5.0 and older: MIT).
