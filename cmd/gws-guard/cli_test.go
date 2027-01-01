package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joaodrp/gws-guard/internal/core"
	"github.com/joaodrp/gws-guard/internal/services/calendar"
	"github.com/joaodrp/gws-guard/internal/services/gmail"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type stubUpstream struct{}

func (stubUpstream) CallTool(_ context.Context, _, tool string, _ map[string]any) (map[string]any, error) {
	switch tool {
	case "list_labels":
		return map[string]any{"labels": []any{map[string]any{"id": "INBOX", "name": "INBOX"}}}, nil
	case "search_threads":
		return map[string]any{"threads": []any{map[string]any{"id": "t1"}}}, nil
	case "get_thread":
		return map[string]any{"messages": []any{
			map[string]any{"id": "m1", "threadId": "t1", "from": "alice@work.com", "subject": "Invoice", "plaintextBody": "Paid", "labelIds": []any{"INBOX"}},
		}}, nil
	case "get_message":
		return map[string]any{"id": "m1", "threadId": "t1", "from": "alice@work.com", "subject": "Invoice", "plaintextBody": "Paid", "labelIds": []any{"INBOX"}}, nil
	case "list_calendars":
		return map[string]any{"calendars": []any{
			map[string]any{"id": "user@example.com", "summary": "Work", "primary": true, "timeZone": "Europe/Lisbon"},
		}}, nil
	case "list_events":
		return map[string]any{"events": []any{
			map[string]any{"id": "ev1", "summary": "Standup", "start": "2026-12-31T09:00:00Z", "end": "2026-12-31T09:30:00Z"},
		}}, nil
	case "suggest_time":
		return map[string]any{
			"timeSlots":        []any{map[string]any{"start": "2026-12-31T10:00:00Z", "end": "2026-12-31T10:30:00Z"}},
			"omittedAttendees": []any{"busy@example.com"},
		}, nil
	}
	return map[string]any{}, nil
}

func runCLI(t *testing.T, stdin string, args ...string) (string, string, error) {
	t.Helper()
	opts := &globalOpts{}
	root := newRootCmd(opts)
	var out, errBuf bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errBuf)
	root.SetIn(strings.NewReader(stdin))
	root.SetArgs(args)
	err := root.ExecuteContext(context.Background())
	return out.String(), errBuf.String(), err
}

func TestDaemonCLICommandsAndStyleContracts(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "test.sock")
	cfg := &core.Config{
		Accounts: map[string]*core.AccountConfig{
			"personal": {
				Gmail:    &core.GmailPolicy{Enabled: true, AllowDrafts: true, ExcludeLabel: "No-LLM", MaxSearchResults: 20, SearchRatePerMinute: 60, DraftRatePerMinute: 60},
				Calendar: &core.CalendarPolicy{Enabled: true, MaxEvents: 25},
			},
		},
	}
	gGuard := gmail.NewGuard(cfg, stubUpstream{}, nil, nil, core.NewRateLimiter())
	cGuard := calendar.NewGuard(cfg, stubUpstream{}, nil, core.NewRateLimiter())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		_ = core.ServeUnixSocket(ctx, sock, func(_ int) *mcp.Server {
			s := mcp.NewServer(&mcp.Implementation{Name: "gws-guard", Version: version}, nil)
			gGuard.RegisterTools(s)
			cGuard.RegisterTools(s)
			return s
		}, nil)
	}()

	// Wait briefly for listener to bind.
	for range 20 {
		if _, err := callDaemonTool(ctx, sock, "gmail_list_accounts", map[string]any{}); err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// 1. Bare command prints help and exits 0 (#25).
	stdout, _, err := runCLI(t, "")
	if err != nil || !strings.Contains(stdout, "Usage:") {
		t.Fatalf("bare command expected help + nil error, got err=%v out=%q", err, stdout)
	}

	// 2. version --json (#26, #30).
	stdout, _, err = runCLI(t, "", "version", "--json")
	if err != nil || !strings.Contains(stdout, `"version": "`+version+`"`) {
		t.Fatalf("version --json failed: err=%v out=%q", err, stdout)
	}

	// 3. gmail accounts list (plain + --json).
	stdout, _, err = runCLI(t, "", "gmail", "accounts", "list", "--socket", sock)
	if err != nil || !strings.Contains(stdout, "personal\tdrafts=true") {
		t.Fatalf("gmail accounts list plain failed: err=%v out=%q", err, stdout)
	}
	stdout, _, err = runCLI(t, "", "gmail", "accounts", "list", "--socket", sock, "--json")
	if err != nil || !strings.Contains(stdout, `"account": "personal"`) {
		t.Fatalf("gmail accounts list --json failed: err=%v out=%q", err, stdout)
	}

	// 4. gmail labels list auto-resolves sole account (#08).
	stdout, _, err = runCLI(t, "", "gmail", "labels", "list", "--socket", sock)
	if err != nil || !strings.Contains(stdout, "INBOX\tINBOX") {
		t.Fatalf("gmail labels list failed: err=%v out=%q", err, stdout)
	}

	// 5. gmail messages search via --query-stdin (#15).
	stdout, _, err = runCLI(t, "invoice\n", "gmail", "messages", "search", "--query-stdin", "--socket", sock)
	if err != nil || !strings.Contains(stdout, "m1\t") || !strings.Contains(stdout, "Invoice") {
		t.Fatalf("gmail messages search --query-stdin failed: err=%v out=%q", err, stdout)
	}

	// 6. gmail drafts create --body - --preview (#15, #18).
	stdout, _, err = runCLI(t, "Hello from stdin\n", "gmail", "drafts", "create", "--subject", "Hi", "--body", "-", "--preview", "--json")
	if err != nil || !strings.Contains(stdout, `"preview": true`) || !strings.Contains(stdout, "Hello from stdin") {
		t.Fatalf("gmail drafts create --preview failed: err=%v out=%q", err, stdout)
	}

	// 7. calendar events list resolves primary -> user@example.com.
	stdout, _, err = runCLI(t, "", "calendar", "events", "list", "--socket", sock)
	if err != nil || !strings.Contains(stdout, "ev1\t") || !strings.Contains(stdout, "Standup") {
		t.Fatalf("calendar events list failed: err=%v out=%q", err, stdout)
	}

	// 7b. calendar times suggest (plain TSV + stderr omitted attendees + --json + missing required flags exit 2).
	stdout, stderr, err := runCLI(t, "", "calendar", "times", "suggest", "--attendee", "alice@example.com", "--from", "2026-12-31T09:00:00Z", "--to", "2026-12-31T17:00:00Z", "--duration", "30", "--socket", sock)
	if err != nil || !strings.Contains(stdout, "2026-12-31T10:00:00Z\t2026-12-31T10:30:00Z") || !strings.Contains(stderr, "busy@example.com") {
		t.Fatalf("calendar times suggest plain failed: err=%v out=%q stderr=%q", err, stdout, stderr)
	}
	stdout, _, err = runCLI(t, "", "calendar", "times", "suggest", "--attendee", "alice@example.com", "--from", "2026-12-31T09:00:00Z", "--to", "2026-12-31T17:00:00Z", "--socket", sock, "--json")
	if err != nil || !strings.Contains(stdout, `"time_slots"`) || !strings.Contains(stdout, `"busy@example.com"`) {
		t.Fatalf("calendar times suggest --json failed: err=%v out=%q", err, stdout)
	}
	if _, _, err = runCLI(t, "", "calendar", "times", "suggest", "--socket", sock); err == nil || classifyError(err).ExitCode != exitUsage {
		t.Fatalf("expected missing --attendee to fail with exit code %d, got err=%v", exitUsage, err)
	}
	if _, _, err = runCLI(t, "", "calendar", "times", "suggest", "--attendee", "alice@example.com", "--socket", sock); err == nil || classifyError(err).ExitCode != exitUsage {
		t.Fatalf("expected missing --from/--to to fail with exit code %d, got err=%v", exitUsage, err)
	}
	if _, _, err = runCLI(t, "", "calendar", "times", "suggest", "--attendee", "alice@example.com", "--from", "tomorrow", "--to", "yesterday", "--socket", sock); err == nil || classifyError(err).ExitCode != exitUsage {
		t.Fatalf("expected invalid RFC3339 --from/--to to fail with exit code %d, got err=%v", exitUsage, err)
	}
	if _, _, err = runCLI(t, "", "calendar", "times", "suggest", "--attendee", "alice@example.com", "--from", "2026-12-31T17:00:00Z", "--to", "2026-12-31T09:00:00Z", "--socket", sock); err == nil || classifyError(err).ExitCode != exitUsage {
		t.Fatalf("expected reversed --from/--to range to fail with exit code %d, got err=%v", exitUsage, err)
	}

	// 8. Unrepresentable flag on wrong subcommand fails with exit code 2 (#03, #44).
	_, _, err = runCLI(t, "", "gmail", "accounts", "list", "--subject", "bad")
	if err == nil {
		t.Fatal("expected unknown flag --subject on accounts list to fail")
	}
	if ce := classifyError(err); ce.ExitCode != exitUsage {
		t.Fatalf("expected exit code %d, got %d (%v)", exitUsage, ce.ExitCode, ce)
	}

	// 9. JSON error envelope on stderr (#46).
	var errOut bytes.Buffer
	writeCLIError(&errOut, classifyError(err), true)
	var envelope map[string]map[string]any
	if jerr := json.Unmarshal(errOut.Bytes(), &envelope); jerr != nil || envelope["error"]["code"] != "INVALID_USAGE" {
		t.Fatalf("expected structured JSON error envelope, got %q (err=%v)", errOut.String(), jerr)
	}
}

func TestDoctorReportsPdftotextStatus(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	cfgTOML := "data_dir = " + `"` + dir + `"` + "\n" +
		"token_store = \"file\"\n" +
		"[accounts.personal.gmail]\n" +
		"enabled = true\n" +
		"client_id = \"cid-1\"\n" +
		"allow_attachments = true\n"
	if err := os.WriteFile(cfgPath, []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	// Run offline with empty PATH so pdftotext is guaranteed missing -> expect warn check in JSON.
	t.Setenv("PATH", "")
	stdout, _, _ := runCLI(t, "", "doctor", "--offline", "--config", cfgPath, "--json")
	if !strings.Contains(stdout, `"service": "pdftotext"`) || !strings.Contains(stdout, `"status": "warn"`) {
		t.Fatalf("expected doctor --json to include pdftotext warn check, got %q", stdout)
	}
}

func TestReadClientSecretPiped(t *testing.T) {
	var errBuf bytes.Buffer
	got, err := readClientSecret(strings.NewReader("  my-test-secret \n"), &errBuf)
	if err != nil || got != "my-test-secret" {
		t.Fatalf("expected trimmed piped secret, got %q err=%v", got, err)
	}
	if errBuf.Len() != 0 {
		t.Fatalf("expected no prompt on non-TTY stdin, got %q", errBuf.String())
	}
}

func TestClassifyErrorApprovalRequired(t *testing.T) {
	cases := []struct {
		name    string
		errText string
		wantRun string
	}{
		{
			name:    "gmail DATA_PROTECTION_POLICY",
			errText: "Google Workspace MCP withheld results (DATA_PROTECTION_POLICY); run: gws-guard approve --account business --service gmail",
			wantRun: "gws-guard approve --account business --service gmail",
		},
		{
			name:    "calendar DLP/approval required",
			errText: "Google Workspace MCP blocked Calendar access (DLP/approval required); run: gws-guard approve --account business --service calendar",
			wantRun: "gws-guard approve --account business --service calendar",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ce := classifyError(errors.New(tc.errText))
			if ce.Code != "APPROVAL_REQUIRED" || ce.ExitCode != exitAuth || ce.Run != tc.wantRun {
				t.Fatalf("got %+v, want Code=APPROVAL_REQUIRED ExitCode=%d Run=%q", ce, exitAuth, tc.wantRun)
			}
		})
	}
	// M1: Unrelated or injected error text mentioning "gws-guard approve" must NOT become APPROVAL_REQUIRED or error.run.
	injected := classifyError(errors.New("open /tmp/gws-guard approve --account x --service gmail; rm -rf /: no such file"))
	if injected.Code == "APPROVAL_REQUIRED" || strings.Contains(injected.Run, "rm -rf") {
		t.Fatalf("M1: untrusted error text leaked into approval classification: %+v", injected)
	}
}

func TestWriteApprovePreamble(t *testing.T) {
	var buf bytes.Buffer
	writeApprovePreamble(&buf, "business", "gmail")
	out := buf.String()
	for _, want := range []string{"business/gmail", "ALLOW_TOOL_ALWAYS", "90 days", "studio.workspace.google.com/settings"} {
		if !strings.Contains(out, want) {
			t.Fatalf("approve preamble missing %q: %q", want, out)
		}
	}
}

func TestReadPromptLineCancelsOnContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	lines := make(chan promptLine) // never receives -> simulates waiting for TTY input
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	done := make(chan error, 1)
	go func() {
		_, _, err := readPromptLine(ctx, lines)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("readPromptLine did not unblock on context cancellation")
	}
}

func TestStylerRespectsNonTTYAndNoColor(t *testing.T) {
	// Non-TTY buffers must never emit ANSI escape sequences.
	var buf bytes.Buffer
	st := newStyler(&buf)
	if st.enabled {
		t.Fatal("expected styler disabled for non-TTY buffer")
	}
	if got := st.boldRed("Error:"); got != "Error:" || strings.Contains(got, "\x1b[") {
		t.Fatalf("unexpected ANSI in non-TTY output: %q", got)
	}

	// Enabled styler emits ANSI and renders inline **bold** markdown.
	on := styler{enabled: true}
	if got := on.badge("OK"); !strings.Contains(got, "\x1b[1;32mOK\x1b[0m") {
		t.Fatalf("expected green OK badge, got %q", got)
	}
	if got := on.formatPromptMarkdown(`read **"Order #1"** now`); !strings.Contains(got, "\x1b[1m\"Order #1\"\x1b[0m") || strings.Contains(got, "**") {
		t.Fatalf("expected markdown bold rendered as ANSI, got %q", got)
	}

	// NO_COLOR disables color even before TTY checks.
	t.Setenv("NO_COLOR", "1")
	if shouldColor(os.Stdout) {
		t.Fatal("expected NO_COLOR=1 to disable color")
	}

	// ANSI-aware column alignment pads by visible rune width, not raw ANSI byte length.
	var tbl bytes.Buffer
	plain := [][]string{{"OK", "personal/gmail"}, {"WARN", "deps/pdftotext"}}
	styled := [][]string{{on.badge("OK"), "personal/gmail"}, {on.badge("WARN"), "deps/pdftotext"}}
	renderAlignedTable(&tbl, plain, styled)
	lines := strings.Split(strings.TrimSpace(tbl.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "\x1b[0m    personal/gmail") || !strings.Contains(lines[1], "\x1b[0m  deps/pdftotext") {
		t.Fatalf("unexpected aligned ANSI table:\n%q", tbl.String())
	}
}

func TestCLIGroupUnknownArgPreviewValidationAndStdinOverflow(t *testing.T) {
	// Unknown subcommand on command group must fail (exit 2), not silently print help.
	if _, _, err := runCLI(t, "", "gmail", "nonexistent"); err == nil {
		t.Fatal("expected unknown subcommand on gmail group to fail")
	}
	// --preview must reject sensitive draft content just like live create.
	if _, _, err := runCLI(t, "Your verification code is 482910\n", "gmail", "drafts", "create", "--subject", "Hi", "--body", "-", "--preview", "--json"); err == nil {
		t.Fatal("expected --preview to reject sensitive OTP draft content")
	}
	// Oversized query stdin (>8 KiB) must be rejected instead of silently truncated.
	big := strings.Repeat("a", 8*1024+10)
	if _, _, err := runCLI(t, big, "gmail", "messages", "search", "--query-stdin"); err == nil {
		t.Fatal("expected oversized --query-stdin to fail")
	}
	// GWS_GUARD_ACCOUNT env var must be reflected in --preview output.
	t.Setenv("GWS_GUARD_ACCOUNT", "business")
	out, _, err := runCLI(t, "Hello\n", "gmail", "drafts", "create", "--subject", "Hi", "--body", "-", "--preview", "--json")
	if err != nil || !strings.Contains(out, `"account": "business"`) {
		t.Fatalf("expected GWS_GUARD_ACCOUNT in preview JSON, got out=%q err=%v", out, err)
	}
}
