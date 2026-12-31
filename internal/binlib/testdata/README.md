# Prebuilt library fixtures

`real/` holds small ar archives sliced from real prebuilt libraries (built with GCC 16.2.0, Debian clang 19.1.7 and
MSVC): only the members the table reads, so tests run on real compiler output without committing whole libraries.
`trim.sh` rebuilds them from the original files mounted at `/libs` with `trim.go`; the libcrypto member's build paths,
compiler flags and build date are overwritten with `x` (same length). They are under permissive licenses, whose texts
are in `licenses/`; they are test data only and no part of the CLI.

`synthetic/` holds stand-ins written for these tests (`synthetic/src`, rebuilt by `mksynthetic.sh`), with no code of
the libraries they are named after: LZO is GPL-2.0 and MariaDB Connector/C LGPL-2.1.

| File | What it shows |
|---|---|
| liblzo2.a | LZO 1.08 named liblzo2: `"1.08"` + `lzo_version()` = 0x1080 |
| liblzo.a | the same, `lzo_version` stack-protected (canary before the `mov eax`) |
| lzo2.lib | COFF member, NUL-terminated long name with a build path, as MSVC's lib.exe writes it |
| libmariadb.a | `"3.4.11"` and `"10.8.8"`, `mysql_get_client_version` = 30411 |

| File | Source (md5) | Members | What it shows | License |
|---|---|---|---|---|
| libcrypto.a | libcrypto.a (f42c8ae5) | libcrypto-lib-cversion.o | `OpenSSL 3.5.9 29 Sep 2026` + `OpenSSL_version_num` | Apache-2.0 |
| libssl.a | libssl.a (9deaf7bf) | libssl-lib-ssl_init.o | OpenSSL without a version of its own | Apache-2.0 |
| libz.a | libz.a (5119499f) | zutil.c.o, inftrees.c.o | `inflate 1.4 Copyright` + `zlibVersion`'s `"1.4"` | Zlib |
| libzstd.a | libzstd.a (d67718f6) | zstd_common.c.o | bare `"1.6.0"` + `ZSTD_versionNumber` = 10600 | BSD-3-Clause |
| liblua.a, liblualib.a | (a8b8120f), (2c173bba) | lapi.c.o, lstate.c.o; lbaselib.c.o | `Lua 5.0.3`, one package | MIT |
| libfreetype.a, freetype.lib | (87207a3c), (2f39ef9a) | ftinit.c.o(bj) | no version string | FTL |
| libSDL3.a | libSDL3.a (066cbb94) | SDL.c.o | `SDL-release-3.4.18-…` + `SDL_GetVersion_REAL` | Zlib |
| libargon2.a | libargon2.a (773d442e) | argon2.c.o | no release version | CC0-1.0 |
| libmd.a | libmd.a (698ec679) | md2.c.o | no version | BSD-3-Clause |
| libpython.a | libpython.a (d0e1f734) | getversion.c.o, getbuildinfo.c.o, zutil.c.o, inftrees.c.o | Python 3.15.1 + embedded zlib-ng 2.2.5 whose zlib-compatible strings say 1.3.1 | PSF-2.0, Zlib |
| python.lib | python.lib (fda8e66d) | the first 8 | an import library of python.dll: skipped | PSF-2.0 |

`cases.json` lays these out in trees and pins what the walk and the scan return (`go test ./internal/binlib -update`
rewrites it: review the diff). `../../cli/testdata/prebuilt-payload.json` pins the uploaded lockfile of all of them in
`Extern/lib`.

`pe/` holds generated DLLs and executables (12 to 16 KiB, synthetic, no library code): one exported function
returning a string, and a version resource whose values are copied from the real files' (zlib's `win32/zlib1.rc`
built with mingw, libcrypto-3.dll and python313.dll of the Python 3.13.1 embeddable package, SDL3.dll 3.2.0,
freetype.dll 2.13.3 of freetype-windows-binaries). `mkdll.sh` rebuilds them from `pe/src` with mingw-w64 in Docker;
`cases.json` names them `../pe/<file>`.

| File | Version resource | Text in .rdata | What it shows |
|---|---|---|---|
| zlib1.dll | `zlib`, 1.3.1 | none | the version only in the resource: medium |
| zlib1-both.dll | `zlib`, 1.3.1 | `deflate 1.3.1 Copyright …` | resource and string agree: strong |
| zlib1-differs.dll | `zlib`, 1.2.13 | `deflate 1.3.1 Copyright …` | the string wins, the resource is dropped |
| freetype.dll | `FreeType`, fixed 2.13.3.0 only | none | fixed numbers, read where the table opts in |
| python313.dll | `Python`, fixed 3.13.1150.1013 only | none | fixed numbers not read: a build number |
| openssl.exe | `The OpenSSL Toolkit`, 3.0.15 | none | an executable named by its resource |
| tool.exe | `In-house tool`, 1.0 | none | an unknown executable: skipped by the walk, not counted |
