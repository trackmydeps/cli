# Contributing

Issues and pull requests are welcome. For anything larger than a fix, open an issue first so we can agree on the
approach.

## Development

Go 1.27.5 or newer, or only Docker: every `make` target runs in the official images when `go` isn't installed.

```sh
make test       # go test -race ./...
make lint       # golangci-lint (gofmt, goimports, errorlint, misspell and the defaults)
make build      # dist/cve-monitor for this machine
make snapshot   # goreleaser: archives for every platform in dist/
```

The only dependency is `github.com/BurntSushi/toml`; `internal/yaml` is a copy of `gopkg.in/yaml.v3` that reads YAML the
way the server does. Please keep it that way unless there is a strong reason. A dependency that changes also changes
`THIRD_PARTY_LICENSES`.

## Rules

- What the CLI sends is documented in the README and guarded by `TestPayloadHasOnlyTheDocumentedKeys`. A new
  field needs the README first, then the test.
- No telemetry, no calls to anything but the configured URL.
- Never put the token in an error message, a log line or a flag.
- A scan that failed or left something out must never look clean: whatever can't be read is sent and reported as not
  checked, and the exit code follows the README's table.
- Everything sent goes through `sanitize`, everything printed through `report.Clean`.
- Test fixtures hold no code under a license that doesn't allow it here, and nothing from a real private project.
- `pkg/lockfile` must parse exactly like the TrackMyDeps server. Its golden files come from there, so
  open an issue before changing what it returns (`pkg/lockfile/testdata/README.md`).

## Commits

[Conventional commits](https://www.conventionalcommits.org/): `feat: …`, `fix: …`, `docs: …`, `build: …`,
`test: …`, `refactor: …`.
