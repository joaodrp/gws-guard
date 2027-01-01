# Configuration

Annotated template: [config.example.toml](../config.example.toml). Copy it to `~/.config/gws-guard/config.toml` (`chmod 600`) for direct stdio mode, or `/etc/gws-guard/config.toml` for systemd daemon mode.

Each `[accounts.<name>]` block defines independent policies, OAuth clients, and rate limits. Use separate OAuth clients for Gmail and Calendar (and separate Google Cloud projects if you want independent revocation at `myaccount.google.com/connections`, since Google revokes grants per project). Unknown TOML keys are rejected so misspelled policies cannot fail open.

## Global

| Key | Default | Purpose |
| --- | --- | --- |
| `data_dir` | `~/.local/state/gws-guard` | Directory for `0600` OAuth token files (when using file fallback) |
| `audit_log_path` | `<data_dir>/audit.jsonl` | Metadata-only audit log (never logs bodies, subjects, or tokens) |
| `socket_path` | `<data_dir>/run/gws-guard.sock` | Unix socket path used by optional `daemon` / `connect` / CLI modes |
| `token_store` | `"auto"` | `"auto"` (OS keychain with `0600` file fallback for headless/systemd), `"keyring"` (OS keychain only), or `"file"` (`0600` files only) |

## Gmail (`[accounts.<name>.gmail]`)

| Key | Default | Purpose |
| --- | --- | --- |
| `enabled` | `false` | Enable Gmail for this account |
| `endpoint` | `https://gmailmcp.googleapis.com/mcp/v1self` | Google Gmail MCP endpoint |
| `client_id` | *(required)* | OAuth 2.0 client ID |
| `client_secret_env` | `""` | Environment variable holding the OAuth client secret (never stored in TOML) |
| `allow_drafts` | `false` | Allow creating plain-text drafts (`gmail.drafts.create` scope) |
| `allow_attachments` | `false` | Allow extracting safe document/text attachments in memory |
| `allow_image_attachments` | `false` | Opt-in PNG/JPEG image extraction (magic-byte verified, dimension-capped, re-encoded to PNG) |
| `max_attachment_bytes` | `10485760` (10 MiB) | Maximum attachment size (capped at 25 MiB) |
| `exclude_label` | `"No-LLM"` | Gmail label whose messages are hidden unconditionally |
| `blocked_domains` | `[]` | Extra sender domains to quarantine (in addition to built-in auth/security domains) |
| `blocked_senders` | `[]` | Specific sender email addresses to quarantine |
| `allowed_domains` | `[]` | Strict allowlist mode: if non-empty, only mail from these domains is visible (sensitive/blocked domains remain blocked) |
| `extra_quarantine_phrases` | `[]` | Extra case-insensitive phrases (any language) quarantined across messages (including attachment filenames), full extracted attachments, live drafts, and search queries (offline `drafts create --preview` runs built-in rules only; live `create` also applies per-account phrases) |
| `max_search_results` | `20` | Maximum messages returned per search (1-20) |
| `search_rate_per_minute` | `20` | Per-account search rate limit |
| `draft_rate_per_minute` | `6` | Per-account draft creation rate limit |

## Google Calendar (`[accounts.<name>.calendar]`)

| Key | Default | Purpose |
| --- | --- | --- |
| `enabled` | `false` | Enable Google Calendar for this account |
| `endpoint` | `https://calendarmcp.googleapis.com/mcp/v1self` | Google Calendar MCP endpoint |
| `client_id` | *(required)* | OAuth 2.0 client ID |
| `client_secret_env` | `""` | Environment variable holding the OAuth client secret (never stored in TOML) |
| `allow_writes` | `false` | Reserved; writes stay disabled until Google offers a non-deleting Calendar scope |
| `exclude_calendars` | `[]` | Calendar display names or IDs to hide (also disables `calendar_suggest_time` and `calendar times suggest`) |
| `max_events` | `25` | Maximum events returned per query (1-50) |

## Environment variables

| Variable | Purpose |
| --- | --- |
| `GWS_GUARD_CONFIG` | Override `config.toml` path (same as `--config`) |
| `GWS_GUARD_SOCKET` | Override daemon Unix socket path (same as `--socket`) |
| `GWS_GUARD_ACCOUNT` | Default account name (same as `--account`) |
| `<client_secret_env>` | OAuth client secret referenced by `client_secret_env` in `config.toml` |

## Google Workspace org accounts (External data access)

Personal `@gmail.com` accounts allow MCP reads without interactive approval. Google Workspace org accounts default to **Require user approval** for external-sender emails and calendars:

- **Standard users:** Run `gws-guard approve --account <name> --service <gmail|calendar>` once in an interactive terminal and choose **Always allow this tool** (`ALLOW_TOOL_ALWAYS`, valid 90 days; review or revoke at `https://studio.workspace.google.com/settings`).
- **Workspace admins:** Set **External data access -> Allow** under **AI and agents -> Agent access controls -> Settings -> User review for external agents** in Google Admin Console to skip per-tool read approvals org-wide (and unlock `list_calendars` when external/subscribed calendars are present) while keeping `gws-guard`'s local quarantine and read/draft limits active.
