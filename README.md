# gws-guard

Hardened, extensible **Google Workspace MCP security proxy** in Go. Sits between AI agents (Claude Code, OpenCode, Pi, Hermes, OpenBot, Cursor) and Google's official Workspace MCP servers (`gmailmcp.googleapis.com/mcp/v1self`, `calendarmcp.googleapis.com/mcp/v1self`).

## Security Properties

- **OS-level credential isolation:** Run `gws-guard daemon` under a dedicated Linux user (`deploy/gws-guard.service`) and connect agents over a `0660` Unix domain socket via `gws-guard connect`. Agents (and containers) never see OAuth tokens or raw mail.
- **Server-enforced minimal OAuth scopes:** Requests only `gmail.messages.readonly`, `gmail.labels.readonly`, `gmail.drafts.create` (Google rejects `send`/`delete`/`update` at the API), and `calendar.readonly` / `calendar.events.owned`. Refuses to store or load tokens carrying `gmail.send`, `gmail.compose`, `gmail.modify`, `mail.google.com`, `gmail.settings.*`, or full `calendar`.
- **Stateless full-inbox search with pre-LLM quarantine:**
  - Zero local email database staged on disk.
  - Injects `-label:No-LLM -in:drafts`, blocks auth/OTP search queries, hides total counts, and rate-limits searches.
  - Deterministically quarantines 2FA/OTP codes, password resets, magic links, recovery codes, security alerts (EN + PT), `No-LLM`-labeled mail, drafts, and blocked senders/domains before the LLM sees anything. Quarantined messages return an indistinguishable `not found`.
- **Safe attachments:** `gmail_get_attachment` re-checks parent message quarantine first, allowlists PDF/TXT/CSV/JSON/MD/DOCX/XLSX/PNG/JPEG/WebP (`<= 10 MiB`), extracts text in memory (`pdftotext` for PDF, stdlib XML for DOCX/XLSX), and runs the same quarantine + secret filter on extracted text.
- **Safe reversible writes:**
  - Gmail: plain-text `gmail_create_draft` only (no recipients on new drafts; server-derived recipients on replies; never sends).
  - Calendar: personal `calendar_create_event` only (`sendUpdates=none`, no external attendees, no `delete_event`).
- **Sanitization:** Strips `<script>`/`<style>`/`display:none`/`font-size:0`/HTML comments, removes zero-width and Unicode Tag ASCII-smuggling characters (`U+E0000..U+E007F`), scrubs URL query/fragment/high-entropy path tokens, and masks API keys, JWTs, Luhn cards, and IBANs.

## Quickstart

```bash
go install github.com/joaodrp/gws-guard/cmd/gws-guard@latest
cp config.example.toml ~/.config/gws-guard/config.toml
chmod 600 ~/.config/gws-guard/config.toml

# Authorize Gmail and Calendar separately (verifies granted scopes via tokeninfo)
gws-guard auth --account personal --service gmail
gws-guard auth --account personal --service calendar
gws-guard doctor

# Direct stdio mode (Claude Desktop / OpenCode / Pi)
gws-guard serve

# Hardened UDS daemon + thin container/host MCP adapter
gws-guard daemon --socket /run/gws-guard/gws-guard.sock
gws-guard connect --socket /run/gws-guard/gws-guard.sock

# Zero-schema-bloat CLI mode (talks over the same UDS daemon; see skills/gws-guard/SKILL.md)
gws-guard gmail search --account personal --query "from:acme invoice"
gws-guard calendar events --account personal --from 2026-12-30T00:00:00Z --to 2027-01-06T00:00:00Z
```

## Extending to New Google Services

Add a package under `internal/services/<name>/` implementing `core.ServiceGuard` (`Name()`, `RegisterTools(*mcp.Server)`) and register its allowlisted endpoint in `internal/core/upstream.go`. It inherits the UDS daemon, OAuth scope jail, sanitizer, rate limiter, and metadata-only `audit.jsonl`.

## License

MIT
