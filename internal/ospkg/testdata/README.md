# OS package database parity

The paste dialog (`src/inventory/paste.ts`) and the CLI's `server` command (`cve-monitor-agent`, `internal/ospkg`)
both read `/etc/os-release` with `/var/lib/dpkg/status` or `/lib/apk/db/installed`. `parity-os.test.ts` pins what the
paste makes of each case; the agent's `TestWebParity` checks its own parser against the same files.

Each folder is a minimal root file system, read on 2026-11-24 from these images (`cat` of the files):

| Case | Image |
|------|-------|
| `debian-12` | `debian@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75` |
| `debian-13` | `debian@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2` |
| `ubuntu-22.04` | `ubuntu@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb` |
| `ubuntu-24.04` | `ubuntu@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b` |
| `alpine-3.21` | `alpine@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab` |

`ubuntu-24.04-server` is `ubuntu-24.04` with what a server adds: the kernel stanzas `apt-cache show` gives for
`linux-image-generic` 6.8.0-151 and its image, modules and headers (fields cut to the ones dpkg keeps), the same for
an older 6.8.0-45 kernel still installed, a removed 6.8.0-31 image (`deinstall ok config-files`), `libssl3t64` on
hold and `libc6` for i386 too.

`ubuntu-24.04-dpkg-states` holds one stanza per dpkg state (hand-edited on 2026-12-10 from `ubuntu-24.04`'s stanzas,
Status changed): installed, selected for removal or purge but still installed (`deinstall ok installed`,
`purge ok installed`), the states an interrupted or failed apt run leaves (`half-configured`, `unpacked`,
`triggers-pending`, `triggers-awaited`, `reinstreq half-installed`, once with a Version field and once, hand-written,
without one), and two without files (`purge ok not-installed`, `deinstall ok config-files`). Every state with files on
disk is read; one without a version is listed with `uncheckedReason` `dpkg-no-version`, never dropped.

`../fixtures/os/<case>.query.txt` is the `dpkg-query` or `apk list --installed` output of the same image: the test
checks that the database gives the same packages. The dpkg ones are the four columns `DPKG_COMMAND` had before its
status column (`${db:Status-Abbrev}`, 2026-12-10), so they also stand for pastes of the older command.

## Changing the parser

1. Change `paste.ts`, run `npx vitest run -u src/test/parity-os.test.ts` and review the golden diff.
2. Copy this folder to the agent: `cp -r web/frontend/src/test/parity-os/. ../cve-monitor-agent/internal/ospkg/testdata/`,
   then port the change to `internal/ospkg` until its tests pass.
3. `make parity-check` compares the two folders.
