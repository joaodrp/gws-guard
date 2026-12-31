<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
  <img alt="gws-guard — Guarded Google Workspace MCP and CLI proxy for AI agents" width="320" src="docs/assets/logo-light.svg">
</picture>

**Give AI agents Google Workspace access without handing them your 2FA codes, password resets, or send button.**

[![CI](https://github.com/joaodrp/gws-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/joaodrp/gws-guard/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Hardened Google Workspace MCP proxy and CLI in Go (Gmail &amp; Calendar today, extensible to Drive, Docs, and Tasks). Built on [Google's official Workspace MCP servers](https://developers.google.com/workspace/guides/configure-mcp-servers).

</div>

> [!IMPORTANT]
> An independent open-source project, not affiliated with Google.

## The problem

Giving an AI agent access to your inbox is useful until you think about what lives there: 2FA codes, password-reset links, magic sign-in URLs, bank alerts, and a `send` button. A single prompt injection buried in a newsletter or calendar invite can hijack a raw Gmail MCP server into reading a reset code, forwarding secrets, or deleting threads.

Asking the model to "please ignore sensitive emails" is not security. **Enforcing the boundary outside the model is.**

`gws-guard` sits between your agents (Claude Code, OpenCode, Pi, Cursor, Hermes, containers) and [Google's official Workspace MCP servers](https://developers.google.com/workspace/guides/configure-mcp-servers). It connects to Google's [`/mcp/v1self` self-mode endpoint](https://developers.google.com/workspace/guides/mcp-server-tools) (designed for headless proxies and clients without interactive approval forms, omitting tools that always require interactive approval) and enforces hard OAuth scope jails, deterministic pre-LLM quarantine, prompt-injection sanitization, and optional OS-level credential isolation -- with **zero local email database staged on disk**.

## How it works

```mermaid
flowchart LR
  Agent["AI Agent\n(Claude Code, OpenCode, Cursor, ...)"]
  subgraph Guard["gws-guard"]
    Jail["OAuth Scope & Path Jail"]
    Quar["Pre-LLM Quarantine\n(2FA, resets, No-LLM, drafts)"]
    San["HTML / Unicode / URL / Secret Sanitizer"]
    Att["In-Memory Attachment Extractor"]
    Jail --> Quar --> San --> Att
  end
  Google["Google Official MCP\ngmailmcp / calendarmcp\n/mcp/v1self"]

  Agent --> Guard --> Google
```

Every call passes through three walls by default, plus an optional fourth wall for containers and bash-enabled agents:

1. **Google enforces the write ceiling.** `gws-guard` requests only `gmail.messages.readonly`, `gmail.labels.readonly`, `gmail.drafts.create`, and `calendar.readonly`. Google's API refuses `send`, `delete`, `trash`, and filter edits even if `gws-guard` itself were compromised. Tokens are verified against Google's `tokeninfo` endpoint (exact scope allowlist + `client_id` audience binding) on login, load, and refresh.
2. **Sensitive mail disappears before the LLM sees it.** Live search injects `-label:No-LLM -in:drafts`, blocks auth/OTP search terms, hides result counts, and classifies full message bodies before returning a single byte. 2FA/OTP codes, password resets, magic links, recovery codes, security alerts (EN + PT), `No-LLM`-labeled mail, drafts, and blocked senders/domains return an indistinguishable `not found` (exit `4`).
3. **Everything that gets through is scrubbed.** Hidden HTML (`display:none`, `font-size:0`, comments, `<script>`, `<style>`), zero-width and Unicode Tag smuggling (`U+E0000..U+E007F`), URL query/fragment/high-entropy path tokens, API keys, JWTs, Luhn card numbers, and IBANs are stripped or masked before output.
4. **Optional: isolate OAuth tokens from agents (`daemon` mode).** By default, `gws-guard serve` runs as a single stdio process with zero background services. If you run autonomous agents with shell access or containers (where a prompt-injected agent could `cat` your token file), run `gws-guard daemon` under a separate OS user and expose only its `0660` Unix socket -- agents can talk through the guard, never read the tokens.

See the full [Threat Model](docs/threat-model.md) for trust boundaries, threat-to-control mappings, and residual risks.

## Demo

Use it as an **MCP server** or a **zero-schema-bloat CLI** (companion [SKILL.md](skills/gws-guard/SKILL.md) included) over the exact same hardened daemon:

```console
# Search your full inbox live -- 2FA, resets, drafts, and No-LLM mail are invisible
$ gws-guard gmail messages search 'from:acme invoice' --account personal
18f2a9c0e1b2	2026-12-28T09:14:00Z	billing@acme.com	Invoice #4821

# Read a sanitized message (or pass --json for agents)
$ gws-guard gmail messages get 18f2a9c0e1b2 --account personal
ID: 18f2a9c0e1b2
Thread: 18f2a9c0e1b2
From: billing@acme.com
Date: 2026-12-28T09:14:00Z
Subject: Invoice #4821

Total due: 248.50 EUR. Pay at https://billing.acme.com/pay/[TOKEN] [PARAMS_REDACTED]

Attachments:
  att_01	invoice-4821.pdf	application/pdf	allowed=true

# Probing a quarantined 2FA email looks identical to a missing ID (exit 4)
$ gws-guard gmail messages get 18f2a9c09999 --account personal --json
{"error":{"code":"NOT_FOUND","exit_code":4,"message":"message or thread not found","retryable":false}}

# Draft a reply via stdin (no body in shell history/argv) and preview before saving
$ printf 'Received, thank you!\n' | gws-guard gmail drafts create \
    --account personal --subject 'Re: Invoice #4821' --body - \
    --reply-to 18f2a9c0e1b2 --preview

# Query Google Calendar (excluded private calendars are blocked by canonical ID too)
$ gws-guard calendar events list --account personal --from 2026-12-30T00:00:00Z --to 2027-01-06T00:00:00Z
ev_91a	2026-12-31T10:00:00Z	2026-12-31T11:00:00Z	Q1 Planning
```

## What agents can and cannot do

Anything `gws-guard` cannot make safe is left out on purpose.

| Capability | Allowed | How it is enforced |
| --- | :-: | --- |
| Search & read non-sensitive Gmail | ✅ | Live search over `gmailmcp` `/mcp/v1self`; pre-LLM quarantine + sanitization |
| Read safe attachments (PDF, TXT, CSV, JSON, MD, DOCX, XLSX) | ✅ | Parent re-checked first; in-memory extraction + quarantine on extracted text; `<= 10 MiB` |
| Read image attachments (PNG, JPEG) | ⚙️ | Off by default (`allow_image_attachments = false`); when enabled, sniffed, decoded, dimension-capped, and re-encoded to PNG |
| Create plain-text Gmail drafts | ✅ | `gmail.drafts.create` only; new drafts have no recipients; replies derive recipient server-side; sensitive draft text refused |
| Send, delete, trash, or edit Gmail filters | ❌ | Excluded from OAuth scopes -- refused by Google's API |
| Read 2FA/OTP, password resets, magic links, `No-LLM`, drafts | ❌ | Deterministic quarantine (EN + PT) + indistinguishable `not found` |
| List & read allowed Google Calendars / events | ✅ | `calendar.readonly`; paginated canonical ID allowlist blocks excluded calendars even by raw ID |
| Create or delete Calendar events | ❌ | Disabled until Google offers a non-deleting Calendar write scope |

## Highlights

- 🔒 **Zero local email cache:** Stateless proxy -- no SQLite inbox dump sitting on disk to leak.
- 🧱 **Jailed HTTP transport:** Outbound requests are pinned to exact canonical Google `/mcp/v1self` and Gmail attachment paths; redirects and arbitrary endpoints fail closed.
- 📎 **Safe attachments without disk temp files:** Extracts PDF (`pdftotext`, timeout + output cap + concurrency semaphore) and DOCX/XLSX (stdlib XML) in memory, then runs the same quarantine and secret filter (catches backup-code PDFs).
- 🤖 **Dual frontend (MCP + CLI):** Run standard MCP (`serve` / `connect`) or save context tokens with the `cli.style`-aligned CLI + [SKILL.md](skills/gws-guard/SKILL.md).
- 🚦 **Contractual CLI:** Line-oriented stdout by default, `--json` everywhere (including JSON errors on stderr), `--query-stdin` / `--body -`, `--preview`, `--timeout`, shell completions, and semantic exit codes (`0` ok, `1` runtime, `2` usage, `3` auth, `4` not found, `130`/`143` signals).
- 👥 **Multi-account:** Separate policies, OAuth clients, and rate limits for `personal`, `business`, or any number of accounts.
- 📜 **Metadata-only audit log:** Records timestamp, service, account, tool, outcome, and peer UID in `audit.jsonl` -- never email bodies, subjects, or tokens.
- 🧩 **Extensible by design:** Add Drive, Docs, or Tasks as a new `core.ServiceGuard` package and inherit the daemon, OAuth scope jail, sanitizer, rate limiter, and audit log.

## Install

Requires Go 1.27+ (optional: `pdftotext` from `poppler` for PDF attachments).

```sh
go install github.com/joaodrp/gws-guard/cmd/gws-guard@latest
```

Or build from source:

```sh
git clone https://github.com/joaodrp/gws-guard.git
cd gws-guard
go build -o ~/.local/bin/gws-guard ./cmd/gws-guard
```

## Quickstart

### 1. Create a Google Cloud OAuth client

Follow [Google's Workspace MCP setup guide](https://developers.google.com/workspace/guides/configure-mcp-servers):

1. In [Google Cloud Console](https://console.cloud.google.com/), enable **Gmail API** (`gmail.googleapis.com`), **Gmail MCP** (`gmailmcp.googleapis.com`), and **Calendar MCP** (`calendarmcp.googleapis.com`).
2. Under **Google Auth Platform -> Clients**, create an **OAuth 2.0 Desktop App** client, select **Use this client for an AI-powered agent**, and add your account(s) as test users if the consent screen is in Testing mode.

### 2. Configure accounts

```sh
mkdir -p ~/.config/gws-guard
cp config.example.toml ~/.config/gws-guard/config.toml
chmod 600 ~/.config/gws-guard/config.toml
```

Set your `client_id` in `~/.config/gws-guard/config.toml` and export your client secret in the environment (never stored in the TOML file):

```sh
export GWS_GUARD_CLIENT_SECRET="your-oauth-client-secret"
```

### 3. Authorize and verify scopes

Authorize each service separately; `gws-guard` verifies the exact granted scopes and client audience via Google's `tokeninfo` endpoint before saving the token (`0600`, atomic rename):

```sh
gws-guard auth --account personal --service gmail
gws-guard auth --account personal --service calendar
gws-guard doctor --json
```

### 4. Connect your agents

#### Direct stdio (default -- zero daemon, zero socket)

Point your MCP client straight at `gws-guard serve`. No background service needed.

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

#### Optional: Daemon + Unix socket (for containers, CLI mode, or OS-level token isolation)

Use `daemon` mode when you want to (a) keep OAuth tokens unreadable to bash-enabled agents or containers (run [deploy/gws-guard.service](deploy/gws-guard.service) under a dedicated OS user and mount only the `0660` socket), or (b) run `gws-guard gmail|calendar ...` CLI commands with shared label/calendar caches and rate limits:

```sh
gws-guard daemon --socket /run/gws-guard/gws-guard.sock
```

Then replace `gws-guard serve` in your MCP client config with `gws-guard connect --socket /run/gws-guard/gws-guard.sock`, or let agents invoke the CLI using [skills/gws-guard/SKILL.md](skills/gws-guard/SKILL.md).

## CLI surface

```text
gws-guard
├── daemon      Run hardened Unix domain socket daemon
├── connect     Bridge MCP stdio to a running UDS daemon
├── serve       Run MCP server directly over stdio
├── auth        Authorize an account/service via OAuth2 PKCE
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

Global flags: `--account` (`GWS_GUARD_ACCOUNT`; auto-selected when only one account is configured), `--socket` (`GWS_GUARD_SOCKET`), `--config` (`GWS_GUARD_CONFIG`), `--json`, `--timeout`.

## Extending to new Google services

Implement `core.ServiceGuard` (`Name()`, `RegisterTools(*mcp.Server)`) under `internal/services/<name>/` and add its exact allowlisted endpoint to [internal/core/upstream.go](internal/core/upstream.go). New services inherit the UDS daemon, OAuth scope jail, sanitizer, rate limiter, and audit log automatically.

## Uninstall

```sh
rm -f "$(command -v gws-guard)"
rm -rf ~/.config/gws-guard ~/.local/state/gws-guard
```

## License

[MIT](LICENSE)
