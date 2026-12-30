package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"

	"github.com/joaodrp/gws-guard/internal/core"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// callDaemonTool invokes an MCP tool on a running gws-guard UDS daemon and returns raw JSON.
func callDaemonTool(ctx context.Context, socketPath, tool string, args map[string]any) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("connect to gws-guard daemon (%s): %w", socketPath, err)
	}
	defer conn.Close()

	client := mcp.NewClient(&mcp.Implementation{Name: "gws-guard-cli", Version: version}, nil)
	sess, err := client.Connect(ctx, &mcp.IOTransport{Reader: conn, Writer: conn}, nil)
	if err != nil {
		return nil, fmt.Errorf("mcp handshake failed: %w", err)
	}
	defer sess.Close()

	res, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      tool,
		Arguments: args,
	})
	if err != nil {
		return nil, err
	}
	if res.IsError {
		for _, c := range res.Content {
			if tc, ok := c.(*mcp.TextContent); ok && tc.Text != "" {
				return nil, errors.New(tc.Text)
			}
		}
		return nil, errors.New("tool call failed")
	}
	if res.StructuredContent != nil {
		return json.MarshalIndent(res.StructuredContent, "", "  ")
	}
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			return []byte(tc.Text), nil
		}
	}
	return []byte("{}"), nil
}

func resolveSocket(sockFlag, cfgFlag string) (string, error) {
	if sockFlag != "" {
		return sockFlag, nil
	}
	if env := os.Getenv("GWS_GUARD_SOCKET"); env != "" {
		return env, nil
	}
	cfg, err := core.LoadConfig(cfgFlag)
	if err != nil {
		return "", err
	}
	return cfg.SocketPath, nil
}

func cmdGmail(ctx context.Context, args []string) error {
	if len(args) < 1 {
		return errors.New("usage: gws-guard gmail <accounts|labels|search|get|thread|attachment|draft> [flags]")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("gmail "+sub, flag.ExitOnError)
	sockFlag := fs.String("socket", "", "Daemon Unix domain socket path")
	cfgFlag := fs.String("config", "", "Config path (used if --socket omitted)")
	account := fs.String("account", "", "Account name (e.g. personal, business)")
	query := fs.String("query", "", "Search query")
	id := fs.String("id", "", "Message or thread ID")
	attID := fs.String("attachment", "", "Attachment ID")
	maxRes := fs.Int("max", 10, "Maximum results (1-20)")
	subject := fs.String("subject", "", "Draft subject")
	body := fs.String("body", "", "Draft plain-text body")
	replyTo := fs.String("reply-to", "", "Optional message ID to reply to")
	_ = fs.Parse(rest)

	sock, err := resolveSocket(*sockFlag, *cfgFlag)
	if err != nil {
		return err
	}

	var tool string
	toolArgs := map[string]any{}
	switch sub {
	case "accounts":
		tool = "gmail_list_accounts"
	case "labels":
		tool = "gmail_list_labels"
		toolArgs["account"] = *account
	case "search":
		tool = "gmail_search"
		toolArgs["account"] = *account
		toolArgs["query"] = *query
		toolArgs["max_results"] = *maxRes
	case "get":
		tool = "gmail_get_message"
		toolArgs["account"] = *account
		toolArgs["message_id"] = *id
	case "thread":
		tool = "gmail_get_thread"
		toolArgs["account"] = *account
		toolArgs["thread_id"] = *id
	case "attachment":
		tool = "gmail_get_attachment"
		toolArgs["account"] = *account
		toolArgs["message_id"] = *id
		toolArgs["attachment_id"] = *attID
	case "draft":
		tool = "gmail_create_draft"
		toolArgs["account"] = *account
		toolArgs["subject"] = *subject
		toolArgs["body"] = *body
		if *replyTo != "" {
			toolArgs["reply_to_message_id"] = *replyTo
		}
	default:
		return fmt.Errorf("unknown gmail subcommand %q", sub)
	}

	out, err := callDaemonTool(ctx, sock, tool, toolArgs)
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}

func cmdCalendar(ctx context.Context, args []string) error {
	if len(args) < 1 {
		return errors.New("usage: gws-guard calendar <accounts|list|events|get> [flags]")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("calendar "+sub, flag.ExitOnError)
	sockFlag := fs.String("socket", "", "Daemon Unix domain socket path")
	cfgFlag := fs.String("config", "", "Config path (used if --socket omitted)")
	account := fs.String("account", "", "Account name")
	calID := fs.String("calendar", "primary", "Calendar ID")
	id := fs.String("id", "", "Event ID")
	from := fs.String("from", "", "RFC3339 start time")
	to := fs.String("to", "", "RFC3339 end time")
	maxRes := fs.Int("max", 20, "Maximum events")
	_ = fs.Parse(rest)

	sock, err := resolveSocket(*sockFlag, *cfgFlag)
	if err != nil {
		return err
	}

	var tool string
	toolArgs := map[string]any{}
	switch sub {
	case "accounts":
		tool = "calendar_list_accounts"
	case "list":
		tool = "calendar_list_calendars"
		toolArgs["account"] = *account
	case "events":
		tool = "calendar_list_events"
		toolArgs["account"] = *account
		toolArgs["calendar_id"] = *calID
		toolArgs["max_results"] = *maxRes
		if *from != "" {
			toolArgs["time_min"] = *from
		}
		if *to != "" {
			toolArgs["time_max"] = *to
		}
	case "get":
		tool = "calendar_get_event"
		toolArgs["account"] = *account
		toolArgs["calendar_id"] = *calID
		toolArgs["event_id"] = *id
	default:
		return fmt.Errorf("unknown calendar subcommand %q", sub)
	}

	out, err := callDaemonTool(ctx, sock, tool, toolArgs)
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}
