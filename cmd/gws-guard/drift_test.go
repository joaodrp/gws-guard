package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
	"github.com/joaodrp/gws-guard/internal/core"
	"github.com/joaodrp/gws-guard/internal/services/calendar"
	"github.com/joaodrp/gws-guard/internal/services/gmail"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

// splitShellWords splits a simple shell command line (handling single/double quotes and line continuations).
func splitShellWords(line string) []string {
	var out []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		switch {
		case ch == '\'' && !inDouble:
			inSingle = !inSingle
		case ch == '"' && !inSingle:
			inDouble = !inDouble
		case (ch == ' ' || ch == '\t') && !inSingle && !inDouble:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(ch)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

const (
	readmeHelpStart = "<!-- gws-guard-help:start -->"
	readmeHelpEnd   = "<!-- gws-guard-help:end -->"
)

// extractCLIInvocations finds all `gws-guard <subcmd>...` invocations in markdown or HTML.
func extractCLIInvocations(content string, isHTML bool) [][]string {
	if isHTML {
		tagRe := regexp.MustCompile(`<[^>]+>`)
		content = html.UnescapeString(tagRe.ReplaceAllString(content, " "))
	}
	// Exclude literal `gws-guard help` block (verified separately by TestReadmeHelpOutputMatchesCLI).
	if s := strings.Index(content, readmeHelpStart); s >= 0 {
		if e := strings.Index(content[s:], readmeHelpEnd); e >= 0 {
			content = content[:s] + content[s+e+len(readmeHelpEnd):]
		}
	}
	// Join backslash-continued lines.
	content = strings.ReplaceAll(content, "\\\n", " ")

	var cmds [][]string
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		// Strip leading prompt "$ " or pipeline prefix "... | "
		if idx := strings.Index(line, "gws-guard "); idx >= 0 {
			// Ignore prose sentences mentioning "gws-guard daemon ..." outside shell examples.
			prefix := strings.TrimSpace(line[:idx])
			if isHTML {
				if prefix != "$" {
					continue
				}
			} else if prefix != "" && prefix != "$" && !strings.HasSuffix(prefix, "|") && !strings.HasSuffix(prefix, "--") {
				continue
			}
			cmdPart := line[idx+len("gws-guard "):]
			// Strip trailing shell comments or pipes/background markers.
			if cidx := strings.Index(cmdPart, " #"); cidx >= 0 {
				cmdPart = cmdPart[:cidx]
			}
			cmdPart = strings.TrimSpace(strings.TrimSuffix(cmdPart, "&"))
			words := splitShellWords(cmdPart)
			if len(words) == 0 || words[0] == "[command]" || words[0] == "[flags]" {
				continue
			}
			cmds = append(cmds, words)
		}
	}
	return cmds
}

func TestDocsAndSocialPreviewMatchCLI(t *testing.T) {
	rootDir := repoRoot(t)
	targets := []struct {
		rel    string
		isHTML bool
	}{
		{"README.md", false},
		{"skills/gws-guard/SKILL.md", false},
		{"docs/assets/social-preview.html", true},
	}

	for _, tgt := range targets {
		raw, err := os.ReadFile(filepath.Join(rootDir, tgt.rel))
		if err != nil {
			t.Fatalf("read %s: %v", tgt.rel, err)
		}
		invocations := extractCLIInvocations(string(raw), tgt.isHTML)
		if len(invocations) == 0 {
			t.Fatalf("expected at least one gws-guard CLI invocation in %s", tgt.rel)
		}
		for _, argv := range invocations {
			cmd := newRootCmd(&globalOpts{})
			found, remaining, err := cmd.Find(argv)
			if err != nil {
				t.Errorf("%s: invalid command %q: %v", tgt.rel, strings.Join(argv, " "), err)
				continue
			}
			if found == cmd {
				t.Errorf("%s: command %q did not resolve to any subcommand", tgt.rel, strings.Join(argv, " "))
				continue
			}
			if err := found.ParseFlags(remaining); err != nil {
				t.Errorf("%s: invalid flags in %q: %v", tgt.rel, strings.Join(argv, " "), err)
				continue
			}
			if found.Args != nil {
				if err := found.Args(found, found.Flags().Args()); err != nil {
					t.Errorf("%s: invalid positional args in %q: %v", tgt.rel, strings.Join(argv, " "), err)
				}
			}
		}
	}
}

func TestReadmeHelpOutputMatchesCLI(t *testing.T) {
	t.Setenv("GWS_GUARD_CONFIG", "")
	t.Setenv("GWS_GUARD_SOCKET", "")
	t.Setenv("GWS_GUARD_ACCOUNT", "")

	root := newRootCmd(&globalOpts{})
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetErr(&buf)
	root.SetArgs([]string{"help"})
	if err := root.Execute(); err != nil {
		t.Fatalf("execute gws-guard help: %v", err)
	}
	want := strings.TrimSpace(buf.String())

	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "README.md"))
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	text := string(raw)
	s := strings.Index(text, readmeHelpStart)
	e := strings.Index(text, readmeHelpEnd)
	if s < 0 || e < 0 || e <= s {
		t.Fatalf("README.md is missing %s ... %s markers", readmeHelpStart, readmeHelpEnd)
	}
	section := strings.TrimSpace(text[s+len(readmeHelpStart) : e])
	section = strings.TrimPrefix(section, "```text")
	section = strings.TrimSuffix(section, "```")
	got := strings.TrimSpace(section)

	if got != want {
		t.Fatalf("README.md gws-guard help block drifted from CLI output.\n--- README.md ---\n%s\n--- gws-guard help ---\n%s", got, want)
	}
}

func TestAllServiceLeafCommandsDocumentedInSkill(t *testing.T) {
	rootDir := repoRoot(t)
	skillRaw, err := os.ReadFile(filepath.Join(rootDir, "skills/gws-guard/SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	skillText := string(skillRaw)

	root := newRootCmd(&globalOpts{})
	var walk func(c *cobra.Command, path []string)
	walk = func(c *cobra.Command, path []string) {
		subs := c.Commands()
		if len(subs) == 0 {
			if len(path) >= 2 && (path[0] == "gmail" || path[0] == "calendar") {
				needle := "gws-guard " + strings.Join(path, " ")
				if !strings.Contains(skillText, needle) {
					t.Errorf("leaf command %q is missing from skills/gws-guard/SKILL.md", needle)
				}
			}
			return
		}
		for _, sub := range subs {
			if sub.Hidden {
				continue
			}
			walk(sub, append(append([]string(nil), path...), sub.Name()))
		}
	}
	walk(root, nil)
}

func TestMCPToolsAndScopesMatchThreatModel(t *testing.T) {
	rootDir := repoRoot(t)
	tmRaw, err := os.ReadFile(filepath.Join(rootDir, "docs/threat-model.md"))
	if err != nil {
		t.Fatal(err)
	}
	tmText := string(tmRaw)

	// Verify every RequiredScopes() value is documented in docs/threat-model.md.
	gmailScopes := gmail.RequiredScopes(&core.GmailPolicy{Enabled: true, AllowDrafts: true})
	calScopes := calendar.RequiredScopes(&core.CalendarPolicy{Enabled: true})
	for _, sc := range append(gmailScopes, calScopes...) {
		short := sc[strings.LastIndex(sc, "/")+1:]
		if !strings.Contains(tmText, short) {
			t.Errorf("OAuth scope %q (%s) is not documented in docs/threat-model.md", short, sc)
		}
	}

	// Verify in-memory MCP ListTools registers the expected guard tools and never registers delete/send tools.
	cfg := &core.Config{
		Accounts: map[string]*core.AccountConfig{
			"personal": {
				Gmail:    &core.GmailPolicy{Enabled: true, AllowDrafts: true, AllowAttachments: true},
				Calendar: &core.CalendarPolicy{Enabled: true, AllowWrites: true},
			},
		},
	}
	srv := mcp.NewServer(&mcp.Implementation{Name: "gws-guard", Version: version}, nil)
	gmail.NewGuard(cfg, stubUpstream{}, nil, nil, core.NewRateLimiter()).RegisterTools(srv)
	calendar.NewGuard(cfg, stubUpstream{}, nil, core.NewRateLimiter()).RegisterTools(srv)

	ct, st := mcp.NewInMemoryTransports()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Run(ctx, st) }()

	client := mcp.NewClient(&mcp.Implementation{Name: "drift-test", Version: version}, nil)
	sess, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	listRes, err := sess.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool, len(listRes.Tools))
	for _, tool := range listRes.Tools {
		seen[tool.Name] = true
		low := strings.ToLower(tool.Name)
		if strings.Contains(low, "send") || strings.Contains(low, "delete") || strings.Contains(low, "trash") || tool.Name == "calendar_create_event" {
			t.Errorf("forbidden MCP tool registered: %s", tool.Name)
		}
	}
	for _, want := range []string{
		"gmail_list_accounts", "gmail_list_labels", "gmail_search",
		"gmail_get_message", "gmail_get_thread", "gmail_get_attachment", "gmail_create_draft",
		"calendar_list_accounts", "calendar_list_calendars", "calendar_list_events",
		"calendar_get_event", "calendar_suggest_time",
	} {
		if !seen[want] {
			t.Errorf("expected MCP tool %q to be registered", want)
		}
	}
}

func TestSocialPreviewPNGFresh(t *testing.T) {
	rootDir := repoRoot(t)
	htmlBytes, err := os.ReadFile(filepath.Join(rootDir, "docs/assets/social-preview.html"))
	if err != nil {
		t.Fatalf("read social-preview.html: %v", err)
	}
	sumBytes, err := os.ReadFile(filepath.Join(rootDir, "docs/assets/social-preview.sha256"))
	if err != nil {
		t.Fatalf("read social-preview.sha256 (run ./scripts/render-assets): %v", err)
	}
	pngInfo, err := os.Stat(filepath.Join(rootDir, "docs/assets/social-preview.png"))
	if err != nil || pngInfo.Size() == 0 {
		t.Fatalf("social-preview.png missing or empty (run ./scripts/render-assets): %v", err)
	}
	sum := sha256.Sum256(htmlBytes)
	got := hex.EncodeToString(sum[:])
	want := strings.TrimSpace(string(sumBytes))
	if got != want {
		t.Fatalf("docs/assets/social-preview.html changed without re-rendering PNG (got=%s want=%s); run ./scripts/render-assets", got, want)
	}
}

func TestConfigKeysDocumented(t *testing.T) {
	rootDir := repoRoot(t)
	cfgDocRaw, err := os.ReadFile(filepath.Join(rootDir, "docs/configuration.md"))
	if err != nil {
		t.Fatal(err)
	}
	cfgDocText := string(cfgDocRaw)

	var parsed map[string]any
	if _, err := toml.DecodeFile(filepath.Join(rootDir, "config.example.toml"), &parsed); err != nil {
		t.Fatalf("decode config.example.toml: %v", err)
	}

	checkKey := func(k string) {
		if !strings.Contains(cfgDocText, "`"+k+"`") {
			t.Errorf("config.example.toml key %q is not documented in docs/configuration.md", k)
		}
	}
	for k, v := range parsed {
		if k == "accounts" {
			accs, _ := v.(map[string]any)
			for _, av := range accs {
				am, _ := av.(map[string]any)
				for svc, sv := range am {
					if svc != "gmail" && svc != "calendar" {
						continue
					}
					sm, _ := sv.(map[string]any)
					for sk := range sm {
						checkKey(sk)
					}
				}
			}
			continue
		}
		checkKey(k)
	}
}
