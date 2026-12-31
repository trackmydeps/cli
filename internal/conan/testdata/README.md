# Conan cases

Shared with the CLI (`cve-monitor-agent/internal/conan/testdata`): both readers (`App\Scan\ConanDeps`, Go
`internal/conan`) must give `expected` for each case. Change them here first, then copy the folder over
(`make parity-check` compares the two).

Each case reads one `file` (its base name says how: `conan.lock`, `conanfile.py`, `conanfile.txt`). `expected` lists
one entry per name and version, in the order first seen: `name`, `version` (as written, user, channel, revision and
package id dropped; a `[range]` kept), `isDev` (`tool_requires`, `build_requires`, `test_requires`, a lock's
`build_requires` or build context; false when also a plain requirement), `isDirect` (`null` for a lock, which
doesn't say) and `uncheckedReason` when it can't be checked:

| Reason | Requirement |
|---|---|
| `conan-range` | a version range (`openssl/[>=1.1 <4]`): known only after Conan resolves it |
| `conan-dynamic` | a `conanfile.py` requirement that isn't a plain string (an f-string, a variable, a call); named by an f-string's literal prefix, else its text (100 characters at most) |
| `conan-malformed` | a `conanfile.txt` line or lock reference that isn't `name/version`, or a lock that isn't Conan 1's or 2's JSON (named `conan.lock`) |

`cases.json` was written by running `ConanDeps::packages` over every file (2026-12-07), then reviewed by hand.

## real/

Unmodified files from public repositories, downloaded on 2026-12-07:

| Folder | Repository, commit, path |
|---|---|
| `rippled` | `XRPLF/rippled` `d91e7475`: `conan.lock` (Conan 2) and `conanfile.py` (requires in `requirements()`, a `<host_version>` tool requirement) |
| `plotjuggler` | `facontidavide/PlotJuggler` `e693d6e3`: `conan.lock` (two versions of some packages, timestamps) |
| `user-management` | `prince-chrismc/user-management` `79e7a4ff`: `backend/conan.lock` (Conan 1, `graph_lock.nodes`) |
| `examples2-tool-requires` | `conan-io/examples2` `0b344688`: `tutorial/consuming_packages/different_configurations/conanfile.txt` |
| `examples2-conanfile-py` | `conan-io/examples2` `0b344688`: `tutorial/consuming_packages/conanfile_py/conanfile.py` |
| `cci-libcurl` | `conan-io/conan-center-index` `85067200`: `recipes/libcurl/all/conanfile.py` (ranges, conditional requirements) |

## edge/

Hand-written: `txt` (every section, user/channel, revision, a trailing `@`, a malformed line, a requirement also
listed as a tool), `py` (tuple and list attributes, commented lines, a call over several lines, f-string, attribute
and concatenated requirements, a range, a `requires ==` comparison), `lock-v1-build` (Conan 1 build context),
`lock-malformed`. `py-and-lock` holds a `conanfile.txt` beside a `conan.lock` for the discovery rule (the lock is the
target); it has no case of its own.
