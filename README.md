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

## Why this exists

Google's official Workspace MCP servers and CLI (`gwscli`) give AI agents direct access to your Google Workspace account, which also exposes 2FA codes, password-reset links, magic sign-in URLs, bank alerts, and destructive write permissions (send, delete, modify). A single prompt injection in an email, calendar invite, or shared document can hijack an agent into reading secrets or mutating your account.

`gws-guard` complements Google's official MCP servers by sitting in front of them as a stateless security proxy, enforcing the boundary outside the model instead of relying on prompt rules. Gmail and Google Calendar are supported today; additional Workspace services plug into the same boundary.

## Highlights

- 🔒 **Google-enforced write ceiling:** Requests only narrow read and draft-create OAuth scopes; Google's API itself refuses `send`, `delete`, and `trash`.
- 🛡️ **Pre-LLM quarantine:** 2FA/OTP codes, password resets, magic links, recovery codes, security alerts (20 languages + language-agnostic OTP layout & auth-subdomain detection), drafts, and any mail tagged with your exclusion label (default `No-LLM`) return an indistinguishable `not found` (exit `4`).
- 🧱 **Jailed HTTP transport:** Outbound requests are pinned to Google's official MCP and attachment endpoints; redirects and arbitrary URLs fail closed.
- 🤖 **Dual frontend (MCP + CLI):** Run standard MCP (`gws-guard serve`) with zero daemon, or use the scriptable CLI and [SKILL.md](skills/gws-guard/SKILL.md) to avoid loading MCP tool schemas into context.
- 👥 **Multi-account policies & isolation:** Per-account domain/sender blocklists, strict domain allowlists, calendar exclusions, and rate limits, with optional `daemon` mode (Unix socket) so bash-enabled agents and containers never touch your OAuth token files.
- 🧩 **Extensible across Workspace:** Add Drive, Docs, or Tasks as a new service module and inherit the scope jail, sanitizer, rate limiter, and metadata-only audit log.

## Capabilities

Anything `gws-guard` cannot make safe is excluded on purpose.

### Gmail

| Capability | Status | Enforcement |
| --- | --- | --- |
| Search & read non-sensitive mail | ✅ Allowed | Live search via Google's Gmail MCP server; pre-LLM quarantine + sanitization |
| Read safe attachments (PDF, TXT, CSV, JSON, MD, DOCX, XLSX) | ✅ Allowed | Parent message re-checked first; extracted in memory + quarantined; `<= 10 MiB` |
| Read image attachments (PNG, JPEG) | ⚙️ Opt-in | Off by default (`allow_image_attachments = false`); magic-byte verified, dimension-capped, and re-encoded to PNG when enabled |
| Create plain-text drafts | ✅ Allowed | `gmail.drafts.create` only; no recipients on new drafts; reply recipient derived server-side; sensitive text refused |
| Send, delete, trash, or edit filters | ❌ Blocked | Excluded from OAuth scopes; refused by Google's API |
| Read 2FA/OTP, password resets, magic links, drafts, or excluded-label mail | ❌ Blocked | Deterministic quarantine (20 languages + structural OTP & auth-subdomain detection) + configurable `exclude_label` (default `No-LLM`) & `extra_quarantine_phrases` -> indistinguishable `not found` |

### Google Calendar

| Capability | Status | Enforcement |
| --- | --- | --- |
| List & read allowed calendars and events | ✅ Allowed | `calendar.readonly`; blocks excluded calendars by both display name and underlying calendar ID |
| Suggest free meeting times | ⚙️ Conditional | Available via MCP (`calendar_suggest_time`); disabled automatically when `exclude_calendars` is set |
| Create or delete events | ❌ Blocked | Disabled until Google offers a non-deleting Calendar write scope |

### Other Workspace services

Additional Google Workspace services (such as Drive, Docs, Sheets, or Tasks) can plug into the same security boundary. See [CONTRIBUTING.md](CONTRIBUTING.md) if you want to add one.

## How it works

```mermaid
flowchart LR
  Agent["AI Agent\n(MCP client or CLI)"]
  subgraph Guard["gws-guard"]
    Jail["OAuth Scope & Path Jail"]
    Quar["Pre-LLM Quarantine\n(2FA, resets, excluded label, drafts)"]
    San["HTML / Unicode / URL / Secret Sanitizer"]
    Att["In-Memory Attachment Extractor"]
    Jail --> Quar --> San --> Att
  end
  Google["Google Official MCP\n/mcp/v1self"]

  Agent --> Guard --> Google
```

`gws-guard` connects to Google's [`/mcp/v1self` self-mode endpoint](https://developers.google.com/workspace/guides/mcp-server-tools) (designed for headless proxies without interactive approval forms) and enforces four layers:

1. **Server-enforced OAuth ceiling:** Requests only [`gmail.messages.readonly`, `gmail.labels.readonly`, `gmail.drafts.create`](https://developers.google.com/workspace/gmail/api/auth/scopes), and [`calendar.readonly`](https://developers.google.com/workspace/calendar/api/auth). Exact scopes and `client_id` audience are verified via Google's `tokeninfo` endpoint on login, load, and refresh.
2. **Pre-LLM quarantine:** Live search injects `-label:<exclude_label> -in:drafts` (default `No-LLM`), blocks auth/OTP queries, hides result counts, and classifies full message bodies (`messageFormat=FULL_CONTENT`) before returning a byte.
3. **Content sanitization & safe attachments:** Strips hidden HTML (`display:none`, `font-size:0`, comments, `<script>`, `<style>`) and invisible Unicode smuggling (zero-width and Unicode Tag characters), scrubs URL tokens, and masks API keys, JWTs, payment card numbers (Luhn-validated), and IBANs. Safe attachments are extracted in memory (`pdftotext` for PDF, stdlib XML for DOCX/XLSX) and run through the same quarantine filter.
4. **Optional OS-level token isolation (`daemon` mode):** By default, `gws-guard serve` runs as a single stdio process. For containers or bash-enabled agents that could read local files, run `gws-guard daemon` under a separate OS user and expose only its `0660` Unix socket so agents can never read your OAuth tokens.

See [docs/threat-model.md](docs/threat-model.md) for trust boundaries, threat-to-control mappings, and residual risks.

## Install

`gws-guard` ships as a single static binary for Linux and macOS (`amd64` and `arm64`), with no runtime dependencies. Optional: `pdftotext` from [Poppler](https://poppler.freedesktop.org/) for PDF attachments.

| Channel | Command / Link |
| --- | --- |
| Prebuilt binary | Download from [GitHub Releases](https://github.com/joaodrp/gws-guard/releases/latest) and put `gws-guard` on your `PATH` |
| [mise](https://mise.jdx.dev/) | `mise use -g github:joaodrp/gws-guard` |
| Go (from source) | `go install github.com/joaodrp/gws-guard/cmd/gws-guard@latest` |

## Quickstart

### 1. Create a Google Cloud OAuth client

Follow [Google's Workspace MCP setup guide](https://developers.google.com/workspace/guides/configure-mcp-servers):

1. In [Google Cloud Console](https://console.cloud.google.com/), enable **Gmail API** (`gmail.googleapis.com`), **Gmail MCP** (`gmailmcp.googleapis.com`), **Google Calendar API** (`calendar-json.googleapis.com`), and **Calendar MCP** (`calendarmcp.googleapis.com`).
2. Under **Google Auth Platform -> Clients**, create an **OAuth 2.0 Desktop App** client, select **Use this client for an AI-powered agent**, and add your account(s) as test users if the consent screen is in Testing mode. (Use separate Google Cloud projects if you want independent Google Account revocation per service.)

### 2. Configure accounts

Copy [config.example.toml](config.example.toml) and set your `client_id` values:

```sh
mkdir -p ~/.config/gws-guard
cp config.example.toml ~/.config/gws-guard/config.toml
chmod 600 ~/.config/gws-guard/config.toml
```

By default (`token_store = "auto"`), OAuth tokens and client secrets are saved in your OS keychain (macOS Keychain / Linux Secret Service) with automatic `0600` file fallback for headless servers and systemd daemons. Pass `--client-secret-stdin` on first login to enter each OAuth client secret via a hidden terminal prompt (keeping secrets out of shell history and TOML files), or supply them via `client_secret_env` from your secret manager:

```sh
gws-guard auth --account personal --service gmail --client-secret-stdin
gws-guard auth --account personal --service calendar --client-secret-stdin
gws-guard doctor --json
```

*(Pass `--offline` to `gws-guard doctor` for local-only metadata/scope checks without calling Google's `tokeninfo` endpoint.)*

On a remote/SSH machine where the browser cannot reach `127.0.0.1`, copy the redirected `http://127.0.0.1:...` URL from your browser's address bar and paste it into the waiting terminal.

If Google withholds results with `DATA_PROTECTION_POLICY` or a DLP/grounding error (default on Google Workspace org accounts for external-sender mail/events; personal `@gmail.com` accounts don't need this), you have two options:

1. **Per-app approval (works for any user):** Run the one-time interactive [MCP form-elicitation approval](https://developers.google.com/workspace/guides/mcp-elicitation) and pick **Always allow this tool** (`ALLOW_TOOL_ALWAYS`, valid 90 days; manage at [studio.workspace.google.com/settings](https://studio.workspace.google.com/settings)):

```sh
gws-guard approve --account personal --service gmail
gws-guard approve --account personal --service calendar
```

2. **Org-level policy (Workspace admins):** In Google Admin Console (**AI and agents -> Agent access controls -> Settings -> User review for external agents**), set **External data access** to **Allow** so reads (including full Calendar lists with external/subscribed calendars) run headless without prompts while `gws-guard` enforces all local filters.

### 4. Connect your agents

#### Direct stdio (default: zero daemon, zero socket)

<details>
<summary><strong>Claude Code</strong></summary>

```sh
claude mcp add gws-guard -- gws-guard serve
```

Docs: [Claude Code MCP](https://docs.anthropic.com/en/docs/claude-code/mcp)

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

Docs: [OpenCode MCP servers](https://opencode.ai/docs/mcp-servers/)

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

Docs: [Claude Desktop MCP setup](https://support.claude.com/en/articles/10949351-getting-started-with-local-mcp-servers-on-claude-desktop)

</details>

#### Optional: Daemon + Unix socket (containers, CLI mode, or OS token isolation)

Run `daemon` mode when you want to share label/calendar caches and rate limits across CLI calls, expose a read-only mounted socket directory to containers, or isolate OAuth tokens from host bash agents under a dedicated OS user ([deploy/gws-guard.service](deploy/gws-guard.service) — note that full OS-level isolation from host shell agents requires running the daemon under a separate Unix user such as `gws-guard`, not the agent's own login user):

```sh
gws-guard daemon --socket /run/gws-guard/gws-guard.sock
```

Replace `gws-guard serve` with `gws-guard connect --socket /run/gws-guard/gws-guard.sock`, or use the CLI directly with [skills/gws-guard/SKILL.md](skills/gws-guard/SKILL.md).

## Configuration

Each `[accounts.<name>]` block supports independent OAuth clients, domain/sender blocklists, strict domain allowlists, Gmail exclusion labels, attachment limits, calendar exclusions, and rate limits. See [docs/configuration.md](docs/configuration.md) and [config.example.toml](config.example.toml) for every key and default.

## CLI Demo

Line-oriented stdout by default, `--json` everywhere (including JSON errors on stderr), `--query-stdin` / `--body -`, `--preview`, and semantic exit codes.

```console
# Live inbox search (2FA, resets, drafts, and excluded-label mail are invisible)
$ gws-guard gmail messages search 'from:acme invoice' --account personal
18f2a9c0e1b2	2026-12-28T09:14:00Z	billing@acme.com	Invoice #4821

# Read a sanitized message (URL tokens redacted, safe attachments listed)
$ gws-guard gmail messages get 18f2a9c0e1b2 --account personal

# Quarantined 2FA mail returns indistinguishable not found (exit 4)
$ gws-guard gmail messages get 18f2a9c09999 --account personal --json
{"error":{"code":"NOT_FOUND","exit_code":4,"message":"message or thread not found","retryable":false}}

# Draft a reply via stdin (keeps draft text out of shell history and process lists) and preview first
$ printf 'Received, thank you!\n' | gws-guard gmail drafts create \
    --account personal --subject 'Re: Invoice #4821' --body - \
    --reply-to 18f2a9c0e1b2 --preview

# Query Google Calendar (read-only; excluded calendars blocked by canonical ID)
$ gws-guard calendar events list --account personal --from 2026-12-30T00:00:00Z --to 2027-01-06T00:00:00Z
```

## For AI agents

- **Skill file:** Point CLI-capable agents at [skills/gws-guard/SKILL.md](skills/gws-guard/SKILL.md) to avoid loading MCP tool schemas into context.
- **MCP tools exposed:**
  - Gmail: `gmail_list_accounts`, `gmail_list_labels`, `gmail_search`, `gmail_get_message`, `gmail_get_thread`, `gmail_get_attachment`, `gmail_create_draft`
  - Calendar: `calendar_list_accounts`, `calendar_list_calendars`, `calendar_list_events`, `calendar_get_event`, `calendar_suggest_time`
- **CLI exit codes:** `0` success, `1` runtime/daemon error, `2` invalid usage/flags, `3` auth, scope, or Workspace MCP approval required (`APPROVAL_REQUIRED` includes the exact `gws-guard approve` command in `run`), `4` not found or quarantined, `130`/`143` interrupted (`SIGINT`/`SIGTERM`).
- **JSON error envelope (`--json`, written to `stderr`):** `{"error":{"code":"...","exit_code":4,"message":"...","run":"...","retryable":false}}`.
- **Global flags & env:** `--account` (`GWS_GUARD_ACCOUNT`; auto-selected when one account exists), `--socket` (`GWS_GUARD_SOCKET`), `--config` (`GWS_GUARD_CONFIG`), `--json`, `--timeout` (default `30s`).
- **Audit log:** Metadata-only JSONL (`audit.jsonl`: timestamp, service, account, tool, outcome, peer UID; never email bodies, subjects, or tokens).

## CLI surface

```text
gws-guard
├── serve       Run MCP server directly over stdio (default)
├── daemon      Run hardened Unix-socket daemon
├── connect     Bridge MCP stdio to a running Unix-socket daemon
├── auth        Authorize an account/service via OAuth2 PKCE
├── approve     Complete Google's one-time interactive MCP tool approvals
├── doctor      Verify config, tokens, client binding, and exact scopes
├── gmail
│   ├── accounts list
│   ├── labels list
│   ├── messages search [query] [--query-stdin] [--max 10]
│   ├── messages get <message-id>
│   ├── threads get <thread-id>
│   ├── attachments get <message-id> --attachment <attachment-id>
│   └── drafts create --subject <text> --body <text|-> [--reply-to <id>] [--preview]
├── calendar (cal)
│   ├── accounts list
│   ├── calendars list
│   ├── events list [--calendar primary] [--from RFC3339] [--to RFC3339] [--max 20]
│   └── events get <event-id> [--calendar primary]
├── completion  Generate bash/zsh/fish/powershell completions
└── version     Print version (--json supported)
```

## Uninstall

```sh
rm -f "$(command -v gws-guard)"
rm -rf ~/.config/gws-guard ~/.local/state/gws-guard
```

Also remove any `gws-guard` entries from your OS keychain (macOS Keychain Access / Linux Secret Service), revoke the OAuth grant at [myaccount.google.com/connections](https://myaccount.google.com/connections) (and any saved MCP approvals at [studio.workspace.google.com/settings](https://studio.workspace.google.com/settings)), and disable `gws-guard.service` if you installed the systemd unit.

## License

[MIT](LICENSE). Independent project, not affiliated with Google.
