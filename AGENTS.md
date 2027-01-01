# Agent context

Instructions for AI agents working in `gws-guard`.

## Single source of truth & drift prevention

The Go binary (`cmd/gws-guard` + `internal/services/*`) is the source of truth for CLI commands, flags, MCP tools, and OAuth scopes. `cmd/gws-guard/drift_test.go` enforces that docs and assets stay in sync during `go test ./...` and CI:

- Every `gws-guard ...` command in `README.md`, `skills/gws-guard/SKILL.md`, and `docs/assets/social-preview.html` is parsed against `newRootCmd()`.
- The `gws-guard help` block in `README.md` (between `<!-- gws-guard-help:start -->` and `<!-- gws-guard-help:end -->`) matches the live output of `gws-guard help`.
- Every leaf subcommand under `gmail` and `calendar` must appear in `skills/gws-guard/SKILL.md`.
- Every OAuth scope from `RequiredScopes()` must appear in `docs/threat-model.md`, and forbidden write/delete MCP tools are asserted absent.
- `docs/assets/social-preview.sha256` must match `docs/assets/social-preview.html`.

## Updating docs and visual assets

On any user-facing change (CLI commands/flags, MCP tools, OAuth scopes, policies, config, or defaults), scan and update all affected files in the same pass:

- `README.md`, `skills/gws-guard/SKILL.md`, `docs/configuration.md`, `docs/threat-model.md`, and `config.example.toml`.
- `docs/assets/social-preview.html` (if any showcased command, scope, or headline changes), then run `./scripts/render-assets` to regenerate `docs/assets/social-preview.png` and `docs/assets/social-preview.sha256`.
- Logos (`docs/assets/logo-dark.svg`, `docs/assets/logo-light.svg`) are intentionally service-agnostic and should rarely need changes.
- When `social-preview.png` changes, upload it in GitHub Repo Settings -> Social preview and verify sync with `./scripts/check-social-preview`.

## Verification

Before committing:

```sh
gofmt -w cmd/ internal/
go test -count=1 -race ./...
go vet ./...
```
