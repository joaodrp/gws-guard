package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/joaodrp/gws-guard/internal/core"
	"github.com/joaodrp/gws-guard/internal/services/calendar"
	"github.com/joaodrp/gws-guard/internal/services/gmail"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"
)

// callDaemonTool invokes an MCP tool on a running gws-guard UDS daemon and returns raw JSON.
func callDaemonTool(ctx context.Context, socketPath, tool string, args map[string]any) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, &cliError{
			Code:      "DAEMON_UNAVAILABLE",
			ExitCode:  exitRuntime,
			Message:   fmt.Sprintf("connect to gws-guard daemon (%s): %v", socketPath, err),
			Run:       "gws-guard daemon",
			Retryable: true,
		}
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

// resolveAccount applies precedence: --account > GWS_GUARD_ACCOUNT > sole daemon account.
func resolveAccount(ctx context.Context, opts *globalOpts, sock, listTool string) (string, error) {
	if opts.account != "" {
		return opts.account, nil
	}
	if env := os.Getenv("GWS_GUARD_ACCOUNT"); env != "" {
		return env, nil
	}
	raw, err := callDaemonTool(ctx, sock, listTool, map[string]any{})
	if err != nil {
		return "", err
	}
	var resp struct {
		Accounts []struct {
			Account string `json:"account"`
		} `json:"accounts"`
	}
	if err := json.Unmarshal(raw, &resp); err == nil && len(resp.Accounts) == 1 {
		return resp.Accounts[0].Account, nil
	}
	runHint := "gws-guard gmail accounts list"
	if strings.HasPrefix(listTool, "calendar_") {
		runHint = "gws-guard calendar accounts list"
	}
	return "", &cliError{
		Code:     "INVALID_USAGE",
		ExitCode: exitUsage,
		Message:  "multiple or zero accounts configured; specify --account",
		Run:      runHint,
	}
}

func withTimeout(ctx context.Context, opts *globalOpts) (context.Context, context.CancelFunc) {
	if opts.timeout > 0 {
		return context.WithTimeout(ctx, opts.timeout)
	}
	return ctx, func() {}
}

func emitEmpty(w io.Writer, msg string) {
	if isWriterTTY(w) {
		_, _ = fmt.Fprintln(w, msg)
	}
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	return strings.TrimSpace(s)
}

// --- Gmail commands ---

func newGmailCmd(opts *globalOpts) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "gmail",
		Short: "Read Gmail, inspect safe attachments, and create drafts",
		Args:  cobra.NoArgs,
		RunE:  func(c *cobra.Command, _ []string) error { return c.Help() },
	}
	cmd.AddCommand(
		newGmailAccountsCmd(opts),
		newGmailLabelsCmd(opts),
		newGmailMessagesCmd(opts),
		newGmailThreadsCmd(opts),
		newGmailAttachmentsCmd(opts),
		newGmailDraftsCmd(opts),
	)
	return cmd
}

func newGmailAccountsCmd(opts *globalOpts) *cobra.Command {
	accounts := &cobra.Command{
		Use:   "accounts",
		Short: "Manage Gmail accounts",
		Args:  cobra.NoArgs,
		RunE:  func(c *cobra.Command, _ []string) error { return c.Help() },
	}
	accounts.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List configured Gmail accounts and allowed capabilities",
		Example: "  gws-guard gmail accounts list\n" +
			"  gws-guard gmail accounts list --json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sock, err := resolveSocket(opts.socketPath, opts.configPath)
			if err != nil {
				return err
			}
			ctx, cancel := withTimeout(cmd.Context(), opts)
			defer cancel()
			raw, err := callDaemonTool(ctx, sock, "gmail_list_accounts", map[string]any{})
			if err != nil {
				return err
			}
			if opts.jsonOut {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
				return err
			}
			var out gmail.ListAccountsOut
			if err := json.Unmarshal(raw, &out); err != nil {
				return err
			}
			if len(out.Accounts) == 0 {
				emitEmpty(cmd.OutOrStdout(), "No Gmail accounts configured.")
				return nil
			}
			st := newStyler(cmd.OutOrStdout())
			rows := make([][]string, 0, len(out.Accounts))
			styled := make([][]string, 0, len(out.Accounts))
			for _, a := range out.Accounts {
				d := fmt.Sprintf("drafts=%t", a.AllowDrafts)
				att := fmt.Sprintf("attachments=%t", a.AllowAttachments)
				rows = append(rows, []string{a.Account, d, att})
				styled = append(styled, []string{st.bold(a.Account), st.dim(d), st.dim(att)})
			}
			writeTable(cmd.OutOrStdout(), rows, styled)
			return nil
		},
	})
	return accounts
}

func newGmailLabelsCmd(opts *globalOpts) *cobra.Command {
	labels := &cobra.Command{
		Use:   "labels",
		Short: "Inspect Gmail labels",
		Args:  cobra.NoArgs,
		RunE:  func(c *cobra.Command, _ []string) error { return c.Help() },
	}
	labels.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List Gmail labels for an account",
		Example: "  gws-guard gmail labels list --account personal\n" +
			"  gws-guard gmail labels list --json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sock, err := resolveSocket(opts.socketPath, opts.configPath)
			if err != nil {
				return err
			}
			ctx, cancel := withTimeout(cmd.Context(), opts)
			defer cancel()
			acc, err := resolveAccount(ctx, opts, sock, "gmail_list_accounts")
			if err != nil {
				return err
			}
			raw, err := callDaemonTool(ctx, sock, "gmail_list_labels", map[string]any{"account": acc})
			if err != nil {
				return err
			}
			if opts.jsonOut {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
				return err
			}
			var out gmail.ListLabelsOut
			if err := json.Unmarshal(raw, &out); err != nil {
				return err
			}
			if len(out.Labels) == 0 {
				emitEmpty(cmd.OutOrStdout(), "No labels found.")
				return nil
			}
			st := newStyler(cmd.OutOrStdout())
			rows := make([][]string, 0, len(out.Labels))
			styled := make([][]string, 0, len(out.Labels))
			for _, l := range out.Labels {
				name := oneLine(l.Name)
				rows = append(rows, []string{l.ID, name})
				styled = append(styled, []string{st.dim(l.ID), st.bold(name)})
			}
			writeTable(cmd.OutOrStdout(), rows, styled)
			return nil
		},
	})
	return labels
}

func newGmailMessagesCmd(opts *globalOpts) *cobra.Command {
	msgs := &cobra.Command{
		Use:     "messages",
		Aliases: []string{"msg"},
		Short:   "Search and read Gmail messages",
		Args:    cobra.NoArgs,
		RunE:    func(c *cobra.Command, _ []string) error { return c.Help() },
	}

	var maxRes int
	var queryStdin bool
	searchCmd := &cobra.Command{
		Use:   "search [query]",
		Short: "Search Gmail live (quarantined and draft mail excluded)",
		Example: "  gws-guard gmail messages search 'from:acme invoice' --max 10\n" +
			"  gws-guard gmail messages search 'invoice' --account personal --json\n" +
			"  printf 'from:acme invoice' | gws-guard gmail messages search --query-stdin",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var q string
			switch {
			case queryStdin || (len(args) == 1 && args[0] == "-"):
				b, err := readBoundedStdin(cmd.InOrStdin(), 8*1024, "search query")
				if err != nil {
					return err
				}
				q = strings.TrimSpace(string(b))
			case len(args) == 1:
				q = strings.TrimSpace(args[0])
			default:
				return &cliError{
					Code:     "INVALID_USAGE",
					ExitCode: exitUsage,
					Message:  "search query required as positional argument or via --query-stdin",
					Run:      "gws-guard gmail messages search 'from:acme invoice'",
				}
			}
			if q == "" {
				return &cliError{Code: "INVALID_USAGE", ExitCode: exitUsage, Message: "search query cannot be empty"}
			}
			sock, err := resolveSocket(opts.socketPath, opts.configPath)
			if err != nil {
				return err
			}
			ctx, cancel := withTimeout(cmd.Context(), opts)
			defer cancel()
			acc, err := resolveAccount(ctx, opts, sock, "gmail_list_accounts")
			if err != nil {
				return err
			}
			raw, err := callDaemonTool(ctx, sock, "gmail_search", map[string]any{
				"account":     acc,
				"query":       q,
				"max_results": maxRes,
			})
			if err != nil {
				return err
			}
			if opts.jsonOut {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
				return err
			}
			var out gmail.SearchOut
			if err := json.Unmarshal(raw, &out); err != nil {
				return err
			}
			if len(out.Messages) == 0 {
				emitEmpty(cmd.OutOrStdout(), "No matching messages.")
				return nil
			}
			st := newStyler(cmd.OutOrStdout())
			rows := make([][]string, 0, len(out.Messages))
			styled := make([][]string, 0, len(out.Messages))
			for _, m := range out.Messages {
				d, f, s := oneLine(m.Date), oneLine(m.From), oneLine(m.Subject)
				rows = append(rows, []string{m.MessageID, d, f, s})
				styled = append(styled, []string{st.dim(m.MessageID), st.dim(d), st.cyan(f), st.bold(s)})
			}
			writeTable(cmd.OutOrStdout(), rows, styled)
			return nil
		},
	}
	searchCmd.Flags().IntVar(&maxRes, "max", 10, "Maximum messages to return (1-20)")
	searchCmd.Flags().BoolVar(&queryStdin, "query-stdin", false, "Read search query from stdin (avoids shell history/argv)")

	getCmd := &cobra.Command{
		Use:   "get <message-id>",
		Short: "Read a single sanitized Gmail message",
		Example: "  gws-guard gmail messages get 18f2a9c0e1b2\n" +
			"  gws-guard gmail messages get 18f2a9c0e1b2 --account personal --json",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sock, err := resolveSocket(opts.socketPath, opts.configPath)
			if err != nil {
				return err
			}
			ctx, cancel := withTimeout(cmd.Context(), opts)
			defer cancel()
			acc, err := resolveAccount(ctx, opts, sock, "gmail_list_accounts")
			if err != nil {
				return err
			}
			raw, err := callDaemonTool(ctx, sock, "gmail_get_message", map[string]any{
				"account":    acc,
				"message_id": args[0],
			})
			if err != nil {
				return err
			}
			if opts.jsonOut {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
				return err
			}
			var m gmail.SanitizedMessage
			if err := json.Unmarshal(raw, &m); err != nil {
				return err
			}
			printMessagePlain(cmd.OutOrStdout(), m)
			return nil
		},
	}

	msgs.AddCommand(searchCmd, getCmd)
	return msgs
}

func printMessagePlain(w io.Writer, m gmail.SanitizedMessage) {
	st := newStyler(w)
	fmt.Fprintf(w, "%s %s\n%s %s\n%s %s\n",
		st.dim("ID:"), m.MessageID,
		st.dim("Thread:"), m.ThreadID,
		st.dim("From:"), st.cyan(m.From),
	)
	if m.To != "" {
		fmt.Fprintf(w, "%s %s\n", st.dim("To:"), m.To)
	}
	fmt.Fprintf(w, "%s %s\n%s %s\n\n%s\n",
		st.dim("Date:"), st.dim(m.Date),
		st.dim("Subject:"), st.bold(m.Subject),
		m.Body,
	)
	if len(m.Attachments) > 0 {
		fmt.Fprintf(w, "\n%s\n", st.bold("Attachments:"))
		for _, a := range m.Attachments {
			fmt.Fprintf(w, "  %s\t%s\t%s\t%s\n",
				st.cyan(a.AttachmentID),
				st.bold(oneLine(a.Filename)),
				st.dim(a.MimeType),
				st.dim(fmt.Sprintf("allowed=%t", a.Allowed)),
			)
		}
	}
}

func newGmailThreadsCmd(opts *globalOpts) *cobra.Command {
	threads := &cobra.Command{
		Use:   "threads",
		Short: "Read Gmail threads",
		Args:  cobra.NoArgs,
		RunE:  func(c *cobra.Command, _ []string) error { return c.Help() },
	}
	threads.AddCommand(&cobra.Command{
		Use:   "get <thread-id>",
		Short: "Read a sanitized Gmail thread",
		Example: "  gws-guard gmail threads get 18f2a9c0e1b2\n" +
			"  gws-guard gmail threads get 18f2a9c0e1b2 --json",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sock, err := resolveSocket(opts.socketPath, opts.configPath)
			if err != nil {
				return err
			}
			ctx, cancel := withTimeout(cmd.Context(), opts)
			defer cancel()
			acc, err := resolveAccount(ctx, opts, sock, "gmail_list_accounts")
			if err != nil {
				return err
			}
			raw, err := callDaemonTool(ctx, sock, "gmail_get_thread", map[string]any{
				"account":   acc,
				"thread_id": args[0],
			})
			if err != nil {
				return err
			}
			if opts.jsonOut {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
				return err
			}
			var th gmail.SanitizedThread
			if err := json.Unmarshal(raw, &th); err != nil {
				return err
			}
			for i, m := range th.Messages {
				if i > 0 {
					fmt.Fprintln(cmd.OutOrStdout(), "---")
				}
				printMessagePlain(cmd.OutOrStdout(), m)
			}
			return nil
		},
	})
	return threads
}

func newGmailAttachmentsCmd(opts *globalOpts) *cobra.Command {
	atts := &cobra.Command{
		Use:   "attachments",
		Short: "Extract safe Gmail attachments",
		Args:  cobra.NoArgs,
		RunE:  func(c *cobra.Command, _ []string) error { return c.Help() },
	}
	var attID string
	getCmd := &cobra.Command{
		Use:   "get <message-id>",
		Short: "Fetch and extract a safe attachment from a message",
		Example: "  gws-guard gmail attachments get <msg-id> --attachment <att-id>\n" +
			"  gws-guard gmail attachments get <msg-id> --attachment <att-id> --json",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if attID == "" {
				return &cliError{
					Code:     "INVALID_USAGE",
					ExitCode: exitUsage,
					Message:  "--attachment is required",
					Run:      "gws-guard gmail attachments get <message-id> --attachment <attachment-id>",
				}
			}
			sock, err := resolveSocket(opts.socketPath, opts.configPath)
			if err != nil {
				return err
			}
			ctx, cancel := withTimeout(cmd.Context(), opts)
			defer cancel()
			acc, err := resolveAccount(ctx, opts, sock, "gmail_list_accounts")
			if err != nil {
				return err
			}
			raw, err := callDaemonTool(ctx, sock, "gmail_get_attachment", map[string]any{
				"account":       acc,
				"message_id":    args[0],
				"attachment_id": attID,
			})
			if err != nil {
				return err
			}
			if opts.jsonOut {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
				return err
			}
			var a gmail.AttachmentContent
			if err := json.Unmarshal(raw, &a); err != nil {
				return err
			}
			if a.Kind == "text" {
				fmt.Fprintln(cmd.OutOrStdout(), a.Text)
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\tbytes_b64=%d\n", a.Filename, a.MimeType, len(a.ImageB64))
			}
			return nil
		},
	}
	getCmd.Flags().StringVar(&attID, "attachment", "", "Attachment ID from gmail messages get")
	atts.AddCommand(getCmd)
	return atts
}

func newGmailDraftsCmd(opts *globalOpts) *cobra.Command {
	drafts := &cobra.Command{
		Use:   "drafts",
		Short: "Create plain-text Gmail drafts (never sends)",
		Args:  cobra.NoArgs,
		RunE:  func(c *cobra.Command, _ []string) error { return c.Help() },
	}
	var subject, body, replyTo string
	var preview bool
	createCmd := &cobra.Command{
		Use:   "create",
		Short: "Create a plain-text draft (use --body - to read body from stdin)",
		Example: "  gws-guard gmail drafts create --subject 'Re: Invoice' --body 'Thanks!' --reply-to <msg-id>\n" +
			"  printf 'Line 1\\nLine 2\\n' | gws-guard gmail drafts create --subject 'Notes' --body -\n" +
			"  gws-guard gmail drafts create --subject 'Notes' --body 'Preview me' --preview",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			actualBody := body
			if actualBody == "-" {
				b, err := readBoundedStdin(cmd.InOrStdin(), 256*1024, "draft body")
				if err != nil {
					return err
				}
				actualBody = string(b)
			}
			if strings.TrimSpace(subject) == "" || strings.TrimSpace(actualBody) == "" {
				return &cliError{
					Code:     "INVALID_USAGE",
					ExitCode: exitUsage,
					Message:  "--subject and --body (or --body -) are required",
					Run:      "gws-guard gmail drafts create --subject <subject> --body -",
				}
			}
			if preview {
				cleanSubj, cleanBody, verr := gmail.ValidateDraftContent(subject, actualBody)
				if verr != nil {
					return verr
				}
				payload := map[string]any{
					"preview":             true,
					"account":             opts.account,
					"subject":             cleanSubj,
					"body":                cleanBody,
					"reply_to_message_id": replyTo,
				}
				if opts.jsonOut {
					return writeJSON(cmd.OutOrStdout(), payload)
				}
				st := newStyler(cmd.OutOrStdout())
				fmt.Fprintf(cmd.OutOrStdout(), "%s\n%s %s\n", st.boldYellow("PREVIEW draft (no mutation)"), st.dim("Subject:"), st.bold(cleanSubj))
				if replyTo != "" {
					fmt.Fprintf(cmd.OutOrStdout(), "%s %s\n", st.dim("Reply-To:"), replyTo)
				}
				fmt.Fprintf(cmd.OutOrStdout(), "\n%s\n", cleanBody)
				return nil
			}
			sock, err := resolveSocket(opts.socketPath, opts.configPath)
			if err != nil {
				return err
			}
			ctx, cancel := withTimeout(cmd.Context(), opts)
			defer cancel()
			acc, err := resolveAccount(ctx, opts, sock, "gmail_list_accounts")
			if err != nil {
				return err
			}
			toolArgs := map[string]any{
				"account": acc,
				"subject": subject,
				"body":    actualBody,
			}
			if replyTo != "" {
				toolArgs["reply_to_message_id"] = replyTo
			}
			raw, err := callDaemonTool(ctx, sock, "gmail_create_draft", toolArgs)
			if err != nil {
				return err
			}
			if opts.jsonOut {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
				return err
			}
			var out gmail.CreateDraftOut
			if err := json.Unmarshal(raw, &out); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s\n", out.DraftID)
			return nil
		},
	}
	createCmd.Flags().StringVar(&subject, "subject", "", "Plain-text draft subject")
	createCmd.Flags().StringVar(&body, "body", "", "Plain-text draft body (pass '-' to read from stdin)")
	createCmd.Flags().StringVar(&replyTo, "reply-to", "", "Optional message ID to reply to")
	createCmd.Flags().BoolVarP(&preview, "preview", "n", false, "Preview sanitized draft without creating it")
	drafts.AddCommand(createCmd)
	return drafts
}

// --- Calendar commands ---

func newCalendarCmd(opts *globalOpts) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "calendar",
		Aliases: []string{"cal"},
		Short:   "Query Google Calendar (read-only)",
		Args:    cobra.NoArgs,
		RunE:    func(c *cobra.Command, _ []string) error { return c.Help() },
	}
	cmd.AddCommand(
		newCalendarAccountsCmd(opts),
		newCalendarCalendarsCmd(opts),
		newCalendarEventsCmd(opts),
		newCalendarTimesCmd(opts),
	)
	return cmd
}

func newCalendarAccountsCmd(opts *globalOpts) *cobra.Command {
	accounts := &cobra.Command{
		Use:   "accounts",
		Short: "Manage Calendar accounts",
		Args:  cobra.NoArgs,
		RunE:  func(c *cobra.Command, _ []string) error { return c.Help() },
	}
	accounts.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List configured Google Calendar accounts",
		Example: "  gws-guard calendar accounts list\n" +
			"  gws-guard calendar accounts list --json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sock, err := resolveSocket(opts.socketPath, opts.configPath)
			if err != nil {
				return err
			}
			ctx, cancel := withTimeout(cmd.Context(), opts)
			defer cancel()
			raw, err := callDaemonTool(ctx, sock, "calendar_list_accounts", map[string]any{})
			if err != nil {
				return err
			}
			if opts.jsonOut {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
				return err
			}
			var out calendar.ListAccountsOut
			if err := json.Unmarshal(raw, &out); err != nil {
				return err
			}
			if len(out.Accounts) == 0 {
				emitEmpty(cmd.OutOrStdout(), "No Calendar accounts configured.")
				return nil
			}
			st := newStyler(cmd.OutOrStdout())
			rows := make([][]string, 0, len(out.Accounts))
			styled := make([][]string, 0, len(out.Accounts))
			for _, a := range out.Accounts {
				w := fmt.Sprintf("writes=%t", a.AllowWrites)
				rows = append(rows, []string{a.Account, w})
				styled = append(styled, []string{st.bold(a.Account), st.dim(w)})
			}
			writeTable(cmd.OutOrStdout(), rows, styled)
			return nil
		},
	})
	return accounts
}

func newCalendarCalendarsCmd(opts *globalOpts) *cobra.Command {
	cals := &cobra.Command{
		Use:   "calendars",
		Short: "Inspect accessible Google Calendars",
		Args:  cobra.NoArgs,
		RunE:  func(c *cobra.Command, _ []string) error { return c.Help() },
	}
	cals.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List accessible Google Calendars (excluding blocked calendars)",
		Example: "  gws-guard calendar calendars list --account personal\n" +
			"  gws-guard calendar calendars list --json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sock, err := resolveSocket(opts.socketPath, opts.configPath)
			if err != nil {
				return err
			}
			ctx, cancel := withTimeout(cmd.Context(), opts)
			defer cancel()
			acc, err := resolveAccount(ctx, opts, sock, "calendar_list_accounts")
			if err != nil {
				return err
			}
			raw, err := callDaemonTool(ctx, sock, "calendar_list_calendars", map[string]any{"account": acc})
			if err != nil {
				return err
			}
			if opts.jsonOut {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
				return err
			}
			var out calendar.ListCalendarsOut
			if err := json.Unmarshal(raw, &out); err != nil {
				return err
			}
			if len(out.Calendars) == 0 {
				emitEmpty(cmd.OutOrStdout(), "No accessible calendars.")
				return nil
			}
			st := newStyler(cmd.OutOrStdout())
			rows := make([][]string, 0, len(out.Calendars))
			styled := make([][]string, 0, len(out.Calendars))
			for _, c := range out.Calendars {
				sum := oneLine(c.Summary)
				rows = append(rows, []string{c.ID, sum, c.TimeZone})
				styled = append(styled, []string{st.dim(c.ID), st.bold(sum), st.dim(c.TimeZone)})
			}
			writeTable(cmd.OutOrStdout(), rows, styled)
			return nil
		},
	})
	return cals
}

func newCalendarEventsCmd(opts *globalOpts) *cobra.Command {
	events := &cobra.Command{
		Use:   "events",
		Short: "List and read calendar events",
		Args:  cobra.NoArgs,
		RunE:  func(c *cobra.Command, _ []string) error { return c.Help() },
	}

	var calID, from, to string
	var maxRes int
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List sanitized events in a time range",
		Example: "  gws-guard calendar events list --from 2026-12-30T00:00:00Z --to 2027-01-06T00:00:00Z\n" +
			"  gws-guard calendar events list --account personal --json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sock, err := resolveSocket(opts.socketPath, opts.configPath)
			if err != nil {
				return err
			}
			ctx, cancel := withTimeout(cmd.Context(), opts)
			defer cancel()
			acc, err := resolveAccount(ctx, opts, sock, "calendar_list_accounts")
			if err != nil {
				return err
			}
			toolArgs := map[string]any{
				"account":     acc,
				"calendar_id": calID,
				"max_results": maxRes,
			}
			if from != "" {
				toolArgs["time_min"] = from
			}
			if to != "" {
				toolArgs["time_max"] = to
			}
			raw, err := callDaemonTool(ctx, sock, "calendar_list_events", toolArgs)
			if err != nil {
				return err
			}
			if opts.jsonOut {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
				return err
			}
			var out calendar.ListEventsOut
			if err := json.Unmarshal(raw, &out); err != nil {
				return err
			}
			if len(out.Events) == 0 {
				emitEmpty(cmd.OutOrStdout(), "No events found.")
				return nil
			}
			st := newStyler(cmd.OutOrStdout())
			rows := make([][]string, 0, len(out.Events))
			styled := make([][]string, 0, len(out.Events))
			for _, e := range out.Events {
				sum := oneLine(e.Summary)
				rows = append(rows, []string{e.ID, e.Start, e.End, sum})
				styled = append(styled, []string{st.dim(e.ID), st.cyan(e.Start), st.dim(e.End), st.bold(sum)})
			}
			writeTable(cmd.OutOrStdout(), rows, styled)
			return nil
		},
	}
	listCmd.Flags().StringVar(&calID, "calendar", "primary", "Calendar ID")
	listCmd.Flags().StringVar(&from, "from", "", "RFC3339 start time")
	listCmd.Flags().StringVar(&to, "to", "", "RFC3339 end time")
	listCmd.Flags().IntVar(&maxRes, "max", 20, "Maximum events to return")

	var getCalID string
	getCmd := &cobra.Command{
		Use:   "get <event-id>",
		Short: "Get a single sanitized calendar event",
		Example: "  gws-guard calendar events get ev123\n" +
			"  gws-guard calendar events get ev123 --account personal --json",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sock, err := resolveSocket(opts.socketPath, opts.configPath)
			if err != nil {
				return err
			}
			ctx, cancel := withTimeout(cmd.Context(), opts)
			defer cancel()
			acc, err := resolveAccount(ctx, opts, sock, "calendar_list_accounts")
			if err != nil {
				return err
			}
			raw, err := callDaemonTool(ctx, sock, "calendar_get_event", map[string]any{
				"account":     acc,
				"calendar_id": getCalID,
				"event_id":    args[0],
			})
			if err != nil {
				return err
			}
			if opts.jsonOut {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
				return err
			}
			var e calendar.SanitizedEvent
			if err := json.Unmarshal(raw, &e); err != nil {
				return err
			}
			st := newStyler(cmd.OutOrStdout())
			fmt.Fprintf(cmd.OutOrStdout(), "%s %s\n%s %s\n%s %s\n%s %s\n",
				st.dim("ID:"), e.ID,
				st.dim("Summary:"), st.bold(e.Summary),
				st.dim("Start:"), st.cyan(e.Start),
				st.dim("End:"), st.dim(e.End),
			)
			if e.Location != "" {
				fmt.Fprintf(cmd.OutOrStdout(), "%s %s\n", st.dim("Location:"), e.Location)
			}
			if e.Description != "" {
				fmt.Fprintf(cmd.OutOrStdout(), "\n%s\n", e.Description)
			}
			return nil
		},
	}
	getCmd.Flags().StringVar(&getCalID, "calendar", "primary", "Calendar ID")

	events.AddCommand(listCmd, getCmd)
	return events
}

func newCalendarTimesCmd(opts *globalOpts) *cobra.Command {
	times := &cobra.Command{
		Use:   "times",
		Short: "Suggest free meeting times",
		Args:  cobra.NoArgs,
		RunE:  func(c *cobra.Command, _ []string) error { return c.Help() },
	}

	var attendees []string
	var from, to string
	var duration int
	suggestCmd := &cobra.Command{
		Use:   "suggest",
		Short: "Suggest free meeting times for attendees (disabled when calendars are excluded)",
		Example: "  gws-guard calendar times suggest --attendee alice@example.com --from 2026-12-30T09:00:00Z --to 2026-12-30T17:00:00Z --duration 30\n" +
			"  gws-guard calendar times suggest --attendee alice@example.com --from 2026-12-30T09:00:00Z --to 2026-12-30T17:00:00Z --json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cleaned := make([]string, 0, len(attendees))
			for _, a := range attendees {
				if trimmed := strings.TrimSpace(a); trimmed != "" {
					cleaned = append(cleaned, trimmed)
				}
			}
			if len(cleaned) == 0 {
				return &cliError{
					Code:     "INVALID_USAGE",
					ExitCode: exitUsage,
					Message:  "--attendee is required",
					Run:      "gws-guard calendar times suggest --attendee alice@example.com --from <RFC3339> --to <RFC3339> --duration 30",
				}
			}
			fromTrimmed := strings.TrimSpace(from)
			toTrimmed := strings.TrimSpace(to)
			if fromTrimmed == "" || toTrimmed == "" {
				return &cliError{
					Code:     "INVALID_USAGE",
					ExitCode: exitUsage,
					Message:  "--from and --to (RFC3339) are required",
					Run:      "gws-guard calendar times suggest --attendee alice@example.com --from <RFC3339> --to <RFC3339> --duration 30",
				}
			}
			fromTime, err := time.Parse(time.RFC3339, fromTrimmed)
			if err != nil {
				return &cliError{
					Code:     "INVALID_USAGE",
					ExitCode: exitUsage,
					Message:  fmt.Sprintf("invalid --from timestamp (expected RFC3339): %v", err),
				}
			}
			toTime, err := time.Parse(time.RFC3339, toTrimmed)
			if err != nil {
				return &cliError{
					Code:     "INVALID_USAGE",
					ExitCode: exitUsage,
					Message:  fmt.Sprintf("invalid --to timestamp (expected RFC3339): %v", err),
				}
			}
			if !toTime.After(fromTime) {
				return &cliError{
					Code:     "INVALID_USAGE",
					ExitCode: exitUsage,
					Message:  "--to must be after --from",
				}
			}
			if duration <= 0 {
				return &cliError{
					Code:     "INVALID_USAGE",
					ExitCode: exitUsage,
					Message:  "--duration must be positive",
				}
			}
			sock, err := resolveSocket(opts.socketPath, opts.configPath)
			if err != nil {
				return err
			}
			ctx, cancel := withTimeout(cmd.Context(), opts)
			defer cancel()
			acc, err := resolveAccount(ctx, opts, sock, "calendar_list_accounts")
			if err != nil {
				return err
			}
			toolArgs := map[string]any{
				"account":          acc,
				"attendee_emails":  cleaned,
				"time_min":         fromTrimmed,
				"time_max":         toTrimmed,
				"duration_minutes": duration,
			}
			raw, err := callDaemonTool(ctx, sock, "calendar_suggest_time", toolArgs)
			if err != nil {
				return err
			}
			if opts.jsonOut {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
				return err
			}
			var out calendar.SuggestTimeOut
			if err := json.Unmarshal(raw, &out); err != nil {
				return err
			}
			if len(out.TimeSlots) == 0 {
				emitEmpty(cmd.OutOrStdout(), "No free time slots found.")
			} else {
				st := newStyler(cmd.OutOrStdout())
				rows := make([][]string, 0, len(out.TimeSlots))
				styled := make([][]string, 0, len(out.TimeSlots))
				for _, slot := range out.TimeSlots {
					start := slotTimeValue(slot, "start", "startTime")
					end := slotTimeValue(slot, "end", "endTime")
					if start != "" || end != "" {
						rows = append(rows, []string{start, end})
						styled = append(styled, []string{st.cyan(start), st.dim(end)})
					} else if b, merr := json.Marshal(slot); merr == nil {
						s := string(b)
						rows = append(rows, []string{s})
						styled = append(styled, []string{s})
					}
				}
				writeTable(cmd.OutOrStdout(), rows, styled)
			}
			if len(out.OmittedAttendees) > 0 {
				stErr := newStyler(cmd.ErrOrStderr())
				fmt.Fprintf(cmd.ErrOrStderr(), "%s %s\n", stErr.yellow("Omitted attendees:"), strings.Join(out.OmittedAttendees, ", "))
			}
			return nil
		},
	}
	suggestCmd.Flags().StringSliceVar(&attendees, "attendee", nil, "Attendee email address (repeatable or comma-separated)")
	suggestCmd.Flags().StringVar(&from, "from", "", "RFC3339 start time")
	suggestCmd.Flags().StringVar(&to, "to", "", "RFC3339 end time")
	suggestCmd.Flags().IntVar(&duration, "duration", 30, "Desired meeting duration in minutes")

	times.AddCommand(suggestCmd)
	return times
}

func slotTimeValue(m map[string]any, keys ...string) string {
	for _, k := range keys {
		switch v := m[k].(type) {
		case string:
			if v != "" {
				return v
			}
		case map[string]any:
			for _, sub := range []string{"dateTime", "date"} {
				if s, ok := v[sub].(string); ok && s != "" {
					return s
				}
			}
		}
	}
	return ""
}
