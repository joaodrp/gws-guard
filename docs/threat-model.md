# Threat Model

This document states what `gws-guard` protects against, what it assumes, and what it deliberately does not attempt to solve.

## Security goals

1. **Prevent unauthorized account mutations.** An AI agent, even one fully hijacked by prompt injection, must not be able to send email, delete/trash messages, modify Gmail filters/forwarding, or delete Google Calendar events.
2. **Keep high-value auth material out of LLM context.** 2FA/OTP codes, password-reset links, magic sign-in URLs, account recovery codes, security alerts, drafts, and user-tagged `No-LLM` mail must never reach the model.
3. **Isolate OAuth credentials from agent processes.** Agents (host tools or containers) must never have filesystem or environment access to OAuth refresh tokens or client secrets.
4. **Minimize prompt-injection and secret-leakage surface.** Hidden HTML, invisible Unicode smuggling, tokenized URLs, and common secrets (API keys, JWTs, payment cards, IBANs) must be stripped or masked before reaching the model.
5. **Avoid creating a new local data-exfiltration target.** No Google Workspace data (mail, attachments, calendar events, or files) is stored on disk.

## Trust boundaries

```text
[ Untrusted: Email & Calendar Content ]
                 |
                 v
[ Google Official MCP (/mcp/v1self) ]  <-- Server-enforced OAuth scope ceiling
                 |
                 v
[ Trusted TCB: gws-guard daemon ]      <-- Dedicated OS user, holds 0600 tokens,
                 |                         enforces quarantine, sanitization,
                 |                         jailed HTTP transport, rate limits
                 v
[ 0660 Unix Domain Socket ]            <-- OS peer-UID boundary (no tokens)
                 |
                 v
[ Semi-trusted: AI Agent / Container ] <-- Can be steered by prompt injection
```

## Defenses by threat

| Threat | Control | Enforcement layer |
| --- | --- | --- |
| Agent tries to send email, delete mail, or edit forwarding rules | Only [`gmail.messages.readonly`, `gmail.labels.readonly`, and `gmail.drafts.create`](https://developers.google.com/workspace/gmail/api/auth/scopes) are requested; exact scope allowlist verified via `tokeninfo` on auth, load, and refresh | Google API + `gws-guard` |
| Agent tries to delete Calendar events | Calendar is strictly read-only ([`calendar.readonly`](https://developers.google.com/workspace/calendar/api/auth)); `calendar_create_event` is disabled | Google API + `gws-guard` |
| Agent or container steals OAuth tokens from disk/env | Desktop installs store tokens in the OS keychain (`token_store = "auto"` / `"keyring"`); `daemon` mode run under a **separate dedicated OS user** (`gws-guard`, `token_store = "file"`, `0700` state dir) isolates tokens even from host bash agents and containers, which only mount/dial the `0660` UDS socket (running the daemon as the same user as a shell-enabled agent isolates containers and tool surfaces, not same-UID host shell access) | OS keychain + Linux OS permissions |
| Token substitution / wrong OAuth client | `tokeninfo` audience (`aud`) and stored `client_id` must match configured `client_id` | `gws-guard` (`auth.go`) |
| Agent searches for 2FA codes, password resets, or `No-LLM` mail | `-label:No-LLM -in:drafts` injected server-side; auth/OTP query terms blocked; result counts stripped; search rate-limited | `gws-guard` (`gmail.go`, `quarantine.go`) |
| Agent reads a 2FA/reset message directly by ID or thread | Full message (`messageFormat=FULL_CONTENT`) is fetched and classified before returning; quarantined items return indistinguishable `not found` (exit `4`) | `gws-guard` (`gmail.go`, `quarantine.go`) |
| Malformed upstream payload bypasses label/quarantine checks | Policy-bearing fields (`labels`, `labelIds`, `messages`, exclude label ID) are type-checked and fail closed | `gws-guard` (`gmail.go`) |
| Agent reads an excluded private Calendar by opaque ID | Paginated `list_calendars` builds a canonical permitted ID set (resolving `primary` to canonical email ID); `suggest_time` disabled when exclusions exist | `gws-guard` (`calendar.go`) |
| Prompt injection in hidden HTML or Unicode Tag characters | `<script>`, `<style>`, comments, `display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, zero-width chars, and `U+E0000..U+E007F` stripped; HTML parse errors fail closed | `gws-guard` (`sanitize.go`) |
| Backup-code PDF or malicious attachment | Parent message re-checked first; MIME + extension allowlist; binary-in-text rejected; `pdftotext` bounded by 15s timeout, output cap, and 4-slot semaphore; extracted text runs through quarantine + secret filter; images disabled by default and re-encoded to PNG when enabled | `gws-guard` (`attachments.go`) |
| Agent exfiltrates secrets via Gmail draft | Drafts are plain-text only; new drafts have zero recipients; reply recipients derived server-side from non-quarantined parent; subject + body checked against quarantine, auth URLs, and secret masks | `gws-guard` (`gmail.go`) |
| SSRF / redirect to non-Google or legacy write endpoints | `JailedTransport` pins exact HTTPS host + canonical path + HTTP method and disables redirects | `gws-guard` (`upstream.go`) |
| Sensitive query/draft text in `ps` or shell history | CLI supports `--query-stdin` and `--body -` (stdin) | `gws-guard` (`cli.go`) |

## Residual risks and non-goals

- **Novel or obfuscated OTP phrasing:** Deterministic rules cover 20 major languages (Unicode NFKC-normalized with digit/diacritic/whitespace folding), dedicated auth subdomains (`auth.*`, `login.*`, `signin.*`, `sso.*`, `otp.*`, `2fa.*`, `mfa.*`, `verify.*` resolved via public suffix), auth URLs, standalone short automated-email OTP layouts (message bodies only, not attachments/drafts), plus configurable `extra_quarantine_phrases` and `No-LLM` labels — but cannot guarantee 100% recall on arbitrary phrasing in every language. Tagging sensitive senders with a Gmail filter -> `No-LLM` label provides a hard deterministic backstop.
- **Prompt injection in visible plain text:** Sanitization removes hidden HTML and invisible Unicode smuggling, not visible natural-language instructions. The security model assumes the LLM *can* be prompt-injected by visible text, which is why blast radius is capped by read-only + draft-only scopes and pre-LLM quarantine.
- **Image attachments have no OCR:** When `allow_image_attachments = true` (off by default), images are magic-byte verified, dimension-capped, and re-encoded to PNG to strip metadata/exploits, but `gws-guard` does not OCR screenshots or QR codes for 2FA codes. Keep image attachments disabled on accounts that receive visual recovery codes.
- **Host root or same-UID shell compromise:** If an attacker has root on the host — or shell execution under the same OS user that owns the daemon's token store/keyring — they can read stored credentials. Use the dedicated-user systemd deployment ([deploy/gws-guard.service](../deploy/gws-guard.service)) when isolating host bash agents.
- **Malicious Google upstream:** `gws-guard` trusts [Google's official Workspace MCP servers](https://developers.google.com/workspace/guides/mcp-server-tools) (`/mcp/v1self` self-mode endpoint) to enforce OAuth scopes and return accurate message metadata.
- **Draft spam:** An agent with `allow_drafts = true` can create plain-text drafts up to `draft_rate_per_minute` (default `6/min`). It cannot send them.

## Reporting security issues

If you find a quarantine bypass, scope-jail bypass, or parser bug, please open a private security advisory on GitHub instead of a public issue.
