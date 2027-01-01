<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
  <img alt="gws-guard — Guarded Google Workspace MCP and CLI proxy for AI agents" width="320" src="docs/assets/logo-light.svg">
</picture>

[![CI](https://github.com/joaodrp/gws-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/joaodrp/gws-guard/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Security proxy in front of [Google's official Workspace MCP servers](https://developers.google.com/workspace/guides/configure-mcp-servers) for AI agents.

</div>

Giving an AI agent direct access to Google Workspace exposes 2FA codes, password-reset links, and destructive write permissions (`send`, `delete`, `trash`) to prompt injection. `gws-guard` sits in front of Google's headless Workspace MCP endpoint (`/mcp/v1self`) as a stateless proxy and enforces OAuth scope limits, pre-LLM quarantine, and content sanitization outside the model.

## Capabilities

| Service | Allowed | Opt-in / Conditional | Blocked |
| --- | --- | --- | --- |
| **Gmail** | Search and read non-sensitive mail; in-memory safe attachments (PDF, TXT, CSV, JSON, MD, DOCX, XLSX); plain-text drafts | Image attachments (PNG, JPEG; off by default via `allow_image_attachments`, re-encoded to PNG, no OCR) | Send, delete, trash, or edit filters; 2FA/OTP codes, password resets, magic links, recovery codes, drafts, and excluded-label mail |
| **Google Calendar** | List and read allowed calendars and events | `calendar_suggest_time` via MCP (auto-disabled when `exclude_calendars` is set) | Create, modify, or delete events; excluded calendars (blocked by display name and canonical ID) |

Additional Google Workspace services can be added as service modules; see [CONTRIBUTING.md](CONTRIBUTING.md).

## Security model

- **OAuth scope limits:** Requests only `gmail.messages.readonly`, `gmail.labels.readonly`, `gmail.drafts.create`, and `calendar.readonly`. Exact scopes and `client_id` audience are verified via Google's `tokeninfo` endpoint on login, load, and refresh.
- **Pre-LLM quarantine:** Filters 2FA/OTP codes, password resets, magic links, recovery codes (20 languages plus structural OTP and auth-subdomain detection), drafts, and excluded-label mail (`No-LLM` by default) before returning a byte. Quarantined items return indistinguishable `not found` (exit `4`).
- **Sanitization & jailed transport:** Strips hidden HTML, invisible Unicode, URL tokens, and common secrets; extracts safe attachments in memory; pins outbound HTTP to Google's official MCP and attachment endpoints with redirects disabled.
- **Token isolation & audit log:** Stores tokens in the OS keychain (`0600` file fallback) and supports running `gws-guard daemon` under a dedicated OS user behind a `0660` Unix socket so agents and containers never touch credentials. Writes metadata-only JSONL audit logs (`audit.jsonl`).

See [docs/threat-model.md](docs/threat-model.md) for trust boundaries, threat-to-control mappings, and residual risks.

## Install

Single static binary for Linux and macOS (`amd64` / `arm64`). Optional: `pdftotext` from [Poppler](https://poppler.freedesktop.org/) for PDF attachments.

| Channel | Command / Link |
| --- | --- |
| Prebuilt binary | Download from [GitHub Releases](https://github.com/joaodrp/gws-guard/releases/latest) and place `gws-guard` on your `PATH` |
| [mise](https://mise.jdx.dev/) | `mise use -g github:joaodrp/gws-guard` |
| Go (from source) | `go install github.com/joaodrp/gws-guard/cmd/gws-guard@latest` |

## Quickstart

### 1. Create a Google Cloud OAuth client

Follow [Google's Workspace MCP setup guide](https://developers.google.com/workspace/guides/configure-mcp-servers):

1. In [Google Cloud Console](https://console.cloud.google.com/), enable **Gmail API** (`gmail.googleapis.com`), **Gmail MCP** (`gmailmcp.googleapis.com`), **Google Calendar API** (`calendar-json.googleapis.com`), and **Calendar MCP** (`calendarmcp.googleapis.com`).
2. Under **Google Auth Platform -> Clients**, create an **OAuth 2.0 Desktop App** client, select **Use this client for an AI-powered agent**, and add your account(s) as test users if the consent screen is in Testing mode.

### 2. Configure and authorize

Download [config.example.toml](config.example.toml), fill in your `client_id` values, and authorize each service (tokens and client secrets are stored in your OS keychain by default, with `0600` file fallback):

```sh
mkdir -p ~/.config/gws-guard
curl -fsSL https://raw.githubusercontent.com/joaodrp/gws-guard/main/config.example.toml \
  -o ~/.config/gws-guard/config.toml
chmod 600 ~/.config/gws-guard/config.toml

# Edit ~/.config/gws-guard/config.toml with your client_id values, then:
gws-guard auth --account personal --service gmail --client-secret-stdin
gws-guard auth --account personal --service calendar --client-secret-stdin
gws-guard doctor
```

<details>
<summary><strong>Remote/SSH login</strong></summary>

When the browser cannot reach `127.0.0.1`, paste the redirected `http://127.0.0.1:...` URL from your browser's address bar into the waiting terminal.

</details>

<details>
<summary><strong>Google Workspace org accounts (<code>DATA_PROTECTION_POLICY</code> / DLP errors)</strong></summary>

Personal `@gmail.com` accounts do not need this. On Workspace org accounts, either run one-time interactive approvals (pick **Always allow this tool**, valid 90 days; manage at [studio.workspace.google.com/settings](https://studio.workspace.google.com/settings)):

```sh
gws-guard approve --account personal --service gmail
gws-guard approve --account personal --service calendar
```

Or ask a Workspace admin to set **AI and agents -> Agent access controls -> Settings -> User review for external agents -> External data access** to **Allow** in Google Admin Console.

</details>

### 3. Connect your agents

<details>
<summary><strong>Claude Code</strong></summary>

```sh
claude mcp add gws-guard -- gws-guard serve
```

</details>

<details>
<summary><strong>OpenCode</strong></summary>

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "gws-guard": {
      "type": "local",
      "command": ["gws-guard", "serve"]
    }
  }
}
```

</details>

<details>
<summary><strong>Claude Desktop / Cursor</strong></summary>

```json
{
  "mcpServers": {
    "gws-guard": {
      "command": "gws-guard",
      "args": ["serve"]
    }
  }
}
```

</details>

<details>
<summary><strong>Daemon + Unix socket (required for CLI mode; optional for containers or OS token isolation)</strong></summary>

Run `gws-guard daemon` (under a dedicated Unix user with [deploy/gws-guard.service](deploy/gws-guard.service) to isolate tokens from host shell agents) and bridge MCP clients with `gws-guard connect`:

```sh
gws-guard daemon --socket /run/gws-guard/gws-guard.sock
gws-guard connect --socket /run/gws-guard/gws-guard.sock
```

</details>

## Configuration

See [docs/configuration.md](docs/configuration.md) and [config.example.toml](config.example.toml) for all account, policy, quarantine, attachment, and rate-limit options.

## CLI & Agents

CLI subcommands talk to a running `gws-guard daemon`. For CLI-capable agents, point them at [skills/gws-guard/SKILL.md](skills/gws-guard/SKILL.md) to avoid loading MCP tool schemas into context.

```sh
gws-guard daemon                                     # start the local socket daemon
gws-guard gmail messages search 'from:acme invoice'  # quarantined & draft mail excluded
gws-guard gmail messages get <message-id> --json     # exit 4 (NOT_FOUND) if quarantined
gws-guard calendar events list --max 10              # read-only; excluded calendars hidden
```

<details>
<summary><strong>Exposed MCP tools</strong></summary>

- **Gmail:** `gmail_list_accounts`, `gmail_list_labels`, `gmail_search`, `gmail_get_message`, `gmail_get_thread`, `gmail_get_attachment`, `gmail_create_draft`
- **Calendar:** `calendar_list_accounts`, `calendar_list_calendars`, `calendar_list_events`, `calendar_get_event`, `calendar_suggest_time`

</details>

### `gws-guard help`

<!-- gws-guard-help:start -->
```text
gws-guard proxies Gmail and Google Calendar with hard OAuth scope
allowlists, fail-closed 2FA/password-reset quarantine, and prompt-injection
sanitization.

Docs: https://github.com/joaodrp/gws-guard#readme

Usage:
  gws-guard [flags]
  gws-guard [command]

MCP & Daemon Commands:
  connect     Bridge MCP stdio to a running Unix-socket daemon
  daemon      Run hardened Unix domain socket daemon
  serve       Run MCP server over stdio

Service Commands:
  calendar    Query Google Calendar (read-only)
  gmail       Read Gmail, inspect safe attachments, and create drafts

Setup & Diagnostics:
  approve     Complete one-time interactive Google MCP tool approvals
  auth        Authorize an account/service via OAuth2 PKCE
  doctor      Verify config, OAuth tokens, and exact scopes

Additional Commands:
  completion  Generate the autocompletion script for the specified shell
  help        Help about any command
  version     Print gws-guard version

Flags:
      --account string     Account name (env: GWS_GUARD_ACCOUNT; auto-selected if only one)
      --config string      Path to config.toml (env: GWS_GUARD_CONFIG)
  -h, --help               help for gws-guard
      --json               Emit machine-readable JSON on stdout (and JSON errors on stderr)
      --socket string      Daemon Unix domain socket path (env: GWS_GUARD_SOCKET)
      --timeout duration   Timeout for daemon/upstream requests (default 30s)

Use "gws-guard [command] --help" for more information about a command.
```
<!-- gws-guard-help:end -->

## Uninstall

```sh
rm -f "$(command -v gws-guard)"
rm -rf ~/.config/gws-guard ~/.local/state/gws-guard
```

Also remove `gws-guard` entries from your OS keychain, revoke OAuth grants at [myaccount.google.com/connections](https://myaccount.google.com/connections) (and any MCP approvals at [studio.workspace.google.com/settings](https://studio.workspace.google.com/settings)), and disable `gws-guard.service` if installed.

## License

[MIT](LICENSE). Independent project, not affiliated with Google.
