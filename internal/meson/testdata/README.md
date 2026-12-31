# Meson wrap cases

Shared with the CLI (`cve-monitor-agent/internal/meson/testdata`): both readers (`App\Scan\MesonWraps`, Go
`internal/meson`) must give `expected` for each case. Change them here first, then copy the folder over
(`make parity-check` compares the two).

Each case reads every `*.wrap` directly in a `subprojects` folder under `dir` (paths relative to it, as the
package's `path`). `expected` lists one entry per subproject name, the shallowest wrap first: `name` (the
repository's name, `Gitmodules::name`; the wrap's name when there is no URL to show), `version` (a full commit SHA
lowercased, `HEAD` for Meson's `head`, else the revision as written; empty when unchecked) and `uncheckedReason` when
the wrap can't be checked:

| Reason | Wrap |
|---|---|
| `wrap-no-revision` | `[wrap-git]` without a revision (Meson refuses to download it) |
| `wrap-malformed` | Meson can't read it: no section, a first section that isn't `wrap-<type>`, a duplicate key or section, a line without `=`/`:`, no url, a revision with whitespace (inline comments aren't comments), a `directory` with a `/`, a redirect Meson refuses |
| `wrap-local-url` | a path or `file://` URL, not a repository |
| `wrap-wrapdb` | `[wrap-file]` from WrapDB (`wrapdb_version`, or a `wrapdb.mesonbuild.com` source or patch URL): not supported yet |
| `wrap-file` | any other `[wrap-file]`: not supported yet |
| `wrap-not-git` | `[wrap-hg]`, `[wrap-svn]`: not supported yet |
| `wrap-redirect` | `[wrap-redirect]` to a wrap that isn't in the repository (or is inside a downloaded subproject) |

The file is read like Python's configparser reads it for Meson (`=` or `:`, keys case-insensitive, full-line `#`/`;`
comments, indented continuation lines, `[DEFAULT]` values inherited), whitespace being ASCII whitespace. Meson has one
namespace of subprojects in which the main project's wrap wins, so a name is listed once. A wrap inside another wrap's
checkout folder (`subprojects/<directory or name>/…`) is that dependency's own pin, downloaded by Meson, and is left
out. A redirect to a wrap that is read stands for it (`path` is that wrap).

Real files, unmodified, from public repositories at these commits (2026-12-06), every `*.wrap` of the folder:

- `real/gtk`: GNOME/gtk@e64640ba6e86053bdd5fd562e57fdca78c2cf612, `subprojects/` (tags, `main`/`master` branches,
  a release branch `1.28`, commits, `revision=` without spaces, `push-url`, `depth`, gitlab.gnome.org and
  gitlab.freedesktop.org, three WrapDB `[wrap-file]`).
- `real/criterion`: Snaipe/Criterion@a4b2a6073404382643f1fb72a61485e0d40f290a, `subprojects/` (a branch named
  `meson`, tags, commits).
- `real/vapoursynth`: vapoursynth/vapoursynth@e70cd6319ec988aa9786b799fc450fe933f6754d, `subprojects/`
  (`revision = HEAD`, `vulkan-sdk-` tags).
- `real/frida-core`: frida/frida-core@b9fcda74ace24d3b68a8841510f2f056cdc9f2bb, `subprojects/` (commits of forks,
  among them openssl and glib).
- `real/yabridge`: robbert-vdh/yabridge@7529c2d67330f7507649e903ce90782b58153a95, `subprojects/` (commits, the tag
  `v3.7.7_build_19-patched`).
- `real/tad-dftd3`: dftd3/tad-dftd3@d74ed3541fa07173cf1d607a11c33f8c1771e056, `tools/refs/subprojects/` here as
  `subprojects/` (`[wrap-redirect]`s Meson wrote into downloaded subprojects that aren't in the repository).
- `real/pidgin`: Intika-Pidgin/Pidgin@76d639c5504d95148888926b85b589eeb19bdcfd, `subprojects/` (`[wrap-hg]`).
- `real/meson-svn-wrap`: mesonbuild/meson@8b8aa6489e4e485af2bb46e116ea2250a66886da,
  `manual tests/10 svn wrap/subprojects/` (`[wrap-svn]`).

`edge/` is written for what the real files don't cover: Meson's `head`, an upper-case commit, a missing and an empty
revision, an inline comment, credentials in `url` and `push-url`, scp-like, relative and `file://` URLs, `:` and
upper-case keys with comments, CRLF, `[DEFAULT]`, a multi-line revision, the malformed files listed above, a plain
and a WrapDB v1 `[wrap-file]`, a local `[wrap-svn]`, redirects (to a vendored wrap, to a missing one, out of the
folder, without `filename`, into a downloaded checkout), a vendored subproject's wraps (one duplicating a top-level
name) and wraps inside checkout folders (`checkedout.wrap`'s `directory`, `head-lower.wrap`'s name).
