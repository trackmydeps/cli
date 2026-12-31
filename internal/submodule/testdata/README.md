# Submodule fixtures

- `cases.json`, `basic.gitmodules`, `relative.gitmodules`: copied from
  `cve-monitor/web/backend/tests/Fixtures/gitmodules`, where the web app's parser passes the same cases. Change them
  there first, then copy them here. `base` is the superproject's URL that relative submodule URLs resolve against;
  without one, relative submodules are left out.
- `names.json`: copied from the same folder: the one package name of a repository URL (`Name`, the web app's
  `Gitmodules::name`), the engine's lookup key (`RepoUrl::normalize`): lower case, scp-like and any scheme as
  `https://host/path`, credentials, port and a trailing `.git` and slashes dropped.
- `index-v2`, `index-v3`, `index-v4`, `repo.gitmodules`: written by git 2.x on 2026-11-24 for a repository with
  `.gitmodules`, `Extern/README.md` and two gitlinks (`git update-index --add --cacheinfo 160000,<sha>,<path>`):
  `Extern/zlib` at zlib v1.2.11 (`cacf7f1d…`) and `Extern/openssl` at OpenSSL_1_1_1k (`fd78df59…`). v3 has
  `Extern/README.md` marked skip-worktree (an extended flag), v4 compresses the paths
  (`git update-index --index-version 4`).
