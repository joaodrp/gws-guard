# Contributing

## Build from source

Requires Go 1.27+.

```sh
git clone https://github.com/joaodrp/gws-guard.git
cd gws-guard
go build -o ~/.local/bin/gws-guard ./cmd/gws-guard
```

## Verification

Run the test suite (including race detection and CLI/MCP/config/asset drift tests) and linter before opening a PR:

```sh
gofmt -w cmd/ internal/
go test -count=1 -race ./...
go vet ./...
```

## Extending to new Google services

`gws-guard` is designed to scale across Google's official Workspace MCP servers (Drive, Docs, Sheets, Tasks, etc.):

1. Create a package under `internal/services/<name>/` implementing `core.ServiceGuard` (`Name()`, `RegisterTools(*mcp.Server)`).
2. Add the service's exact canonical `/mcp/v1self` endpoint and HTTP methods to [internal/core/upstream.go](internal/core/upstream.go).
3. Wire its policy struct into [internal/core/config.go](internal/core/config.go) and [config.example.toml](config.example.toml), and register the guard in [cmd/gws-guard/main.go](cmd/gws-guard/main.go).
4. Add unit tests covering scope allowlists, fail-closed parsing, and quarantine/sanitization rules, and update `README.md`, `skills/gws-guard/SKILL.md`, and `docs/threat-model.md`.

New services plug into `core`'s OAuth scope jail and optional Unix-socket daemon automatically, and must explicitly invoke `core.SanitizeText`, `core.RateLimiter`, and `core.AuditLogger` in their tool handlers.

## Visual assets

- After editing `docs/assets/social-preview.html`, run `./scripts/render-assets` to regenerate `docs/assets/social-preview.png` and `docs/assets/social-preview.sha256` (verified by `TestSocialPreviewPNGFresh`).
- Maintainers can verify the hosted GitHub social preview matches the repo with `./scripts/check-social-preview`.
