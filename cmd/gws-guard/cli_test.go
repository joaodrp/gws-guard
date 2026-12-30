package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joaodrp/gws-guard/internal/core"
	"github.com/joaodrp/gws-guard/internal/services/gmail"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type stubUpstream struct{}

func (stubUpstream) CallTool(_ context.Context, _, _ string, _ map[string]any) (map[string]any, error) {
	return map[string]any{"labels": []any{map[string]any{"id": "INBOX", "name": "INBOX"}}}, nil
}

func TestDaemonCLIRoundTrip(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "test.sock")
	cfg := &core.Config{
		Accounts: map[string]*core.AccountConfig{
			"personal": {
				Gmail: &core.GmailPolicy{Enabled: true, ExcludeLabel: "No-LLM"},
			},
		},
	}
	guard := gmail.NewGuard(cfg, stubUpstream{}, nil, nil, core.NewRateLimiter())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		_ = core.ServeUnixSocket(ctx, sock, func(_ int) *mcp.Server {
			s := mcp.NewServer(&mcp.Implementation{Name: "gws-guard", Version: version}, nil)
			guard.RegisterTools(s)
			return s
		}, nil)
	}()

	// Wait briefly for listener to bind.
	var out []byte
	var err error
	for range 20 {
		out, err = callDaemonTool(ctx, sock, "gmail_list_accounts", map[string]any{})
		if err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("callDaemonTool failed: %v", err)
	}
	if !strings.Contains(string(out), `"account": "personal"`) {
		t.Fatalf("unexpected CLI output: %s", string(out))
	}
}
