# CMake dependency cases

Shared with the CLI (`cve-monitor-agent/internal/cmake/testdata`): both parsers (`App\Scan\CMakeDeps`, Go
`internal/cmake`) must give `expected` for each case. Change them here first, then copy the folder over
(`make parity-check` compares the two).

Each case reads every file under `dir` (paths relative to it, as the declaring file's `path`). `base` is the project's
repository URL that a relative `GIT_REPOSITORY` resolves against (the web app: the project's web URL, on Bitbucket Data
Center its clone URL; the CLI: the `origin` remote); without one it is unchecked (`cmake-relative-url`). `expected`
lists one entry per distinct declaration, the shallowest file first: `name` (the repository's name, `Gitmodules::name`,
or the declared name when the URL can't be read), `version` (a full commit SHA lowercased, or the ref the engine
resolves: a tag, a branch, `HEAD`, `refs/heads/…` for a branch archive; the raw text when it is unchecked),
`declaration` (`GIT_TAG`, `URL` or `CPM`: what the upgrade hint tells to edit) and `uncheckedReason` when the
declaration can't be read statically.

Real files, unmodified, from public repositories at these commits (2026-12-06):

- `real/modern-cpp-starter`: TheLartians/ModernCppStarter@72b8957f9eb6971764d3433789b50d9653b7ec80, `CMakeLists.txt`,
  `standalone/CMakeLists.txt`, `test/CMakeLists.txt` (CPM shorthand with `@version`, `NAME`/`GITHUB_REPOSITORY`/
  `GIT_TAG`, `VERSION` only, `SOURCE_DIR` only inside `if/else`).
- `real/cpm-examples`: cpm-cmake/CPM.cmake@01678cfe175eab53143640429fdaa57c3c621cc6, `examples/{boost,fmt,gtest,json,yaml}/CMakeLists.txt`
  (`#tag`, `#tag@version`, a release asset URL, `GIT_TAG` with `VERSION`).
- `real/libigl`: libigl/libigl@fef4d6da6a192c91eed6b269c3e9c420c495907a, `cmake/recipes/external/{catch2,eigen,glfw,libigl_tests_data,predicates}.cmake`
  (FetchContent with tags, commits, `tags/5.0.1` on gitlab.com, a URL without `.git`).
- `real/open3d`: isl-org/Open3D@2ce4f7e0270a53694e2be651496313256e453c89, `3rdparty/{curl,eigen,fmt,googletest,zlib}/*.cmake`
  (ExternalProject_Add and FetchContent with release assets, a gitlab.com `/-/archive/` commit, a tag from a variable
  set in `if/else`: unchecked).

`edge/` is written for the cases the real files don't cover: variables (one literal `set()` resolves; set twice, in
`if`, `CACHE`, `$ENV{}`, generator expressions don't), no `GIT_TAG` (`HEAD`), `origin/main`, short and upper-case
SHAs, credentials, relative and scp-like URLs, URL lists, codeload, branch archives, self-hosted GitLab, an unmapped
host, SVN, `SOURCE_DIR` only, CPM's `bb:`/`gl:`/`URI`/archive shorthand, `CPMDeclarePackage`, `CPMFindPackage`,
bracket arguments and comments, a function's parameters, and the same dependency declared in two files.
`bitbucket-dc/` has relative URLs in a Bitbucket Data Center repository, against its clone URL
(`/scm/<project>/<repo>.git`): `../tmd-relative-lib.git` is what Bitbucket itself resolves for the recorded
`TMD/tmd-submodules` (`provider/bitbucket_dc/browse-submodules-libs.json`).
