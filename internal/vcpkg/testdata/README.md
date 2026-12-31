# vcpkg cases

Shared with the CLI (`cve-monitor-agent/internal/vcpkg/testdata`, without `baseline-*.json`): both readers
(`App\Scan\VcpkgDeps`, Go `internal/vcpkg`) must give `expected` for each case. Change them here first, then copy the
folder over (`make parity-check` compares the two).

Each case reads `dir`'s `vcpkg.json` and, when there is one, its `vcpkg-configuration.json`. `expected` lists the
direct dependencies, the top-level ones and then those of every feature the project declares (`features`, default or
not: a build can turn any of them on), one per name (lower case, first one wins), without a feature's dependency on the
project itself: `version` an override's (`version`,
`version-semver`, `version-date`, `version-string`; port version `#n` dropped), else `>=X` for a `version>=`
minimum, else empty; `isDev` for `"host": true`; `baseline` the microsoft/vcpkg commit (`builtin-baseline`, or the
default registry's when it is the builtin one or `github.com/microsoft/vcpkg`) the server reads the version from,
or `uncheckedReason`:

| Reason | Dependency |
|---|---|
| `vcpkg-no-baseline` | no baseline commit to read its version from (the server adds it too for a port missing at that commit) |
| `vcpkg-registry` | served by another registry (`registries[].packages`, or a default registry other than microsoft/vcpkg) |
| `vcpkg-malformed` | a `vcpkg.json` that isn't JSON, whose `dependencies`/`overrides` aren't lists, whose `features` isn't an object or a feature's `dependencies` not a list (named `vcpkg.json`) |

`cases.json` was written by running `VcpkgDeps::packages` over every folder (2026-12-07), then reviewed by hand.

## real/

Unmodified files from public repositories, downloaded on 2026-12-07:

| Folder | Repository, commit, path |
|---|---|
| `cemu` | `cemu-project/Cemu` `fa7a265e`: `vcpkg.json` (Boost ports, overrides) |
| `descent3` | `DescentDevelopers/Descent3` `f5ba8c23`: `vcpkg.json` (`version>=`, a port listed per platform) |
| `kicad` | `KiCad/kicad-source-mirror` `1849c928`: `vcpkg.json` and `vcpkg-configuration.json` (the default registry as microsoft/vcpkg on git, a GitLab registry for three ports, two of them overridden) |
| `google-cloud-cpp-oldest` | `googleapis/google-cloud-cpp` `42aafa23`: `ci/etc/oldest-deps/vcpkg.json` (overrides of every dependency) |

## edge/

Hand-written: `objects` (string and object dependencies, a minimum with a port version, an override per version key,
`host`, Boost ports, a duplicate), `registries` (packages patterns, an upper-case baseline), `foreign-default`,
`no-baseline`, `embedded-config` (`vcpkg-configuration` inside `vcpkg.json`), `malformed`, `features` (the project's
default and optional features, a feature turning on another one, an override, a host tool; added 2026-12-10, security
audit N3) and `features-malformed`.

## baseline-3426db05.json (web only)

`https://raw.githubusercontent.com/microsoft/vcpkg/3426db05b996481ca31e95fff3734cf23e0f51bc/versions/baseline.json`,
downloaded on 2026-12-07 (1,612 ports), trimmed to the ports the tests read (zlib, openssl, curl, boost-asio,
boost-system, fmt, sqlite3, libpng); pkgconf isn't a port at that commit.
