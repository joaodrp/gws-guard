package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/joaodrp/gws-guard/internal/core"
	"github.com/joaodrp/gws-guard/internal/services/calendar"
	"github.com/joaodrp/gws-guard/internal/services/gmail"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"golang.org/x/term"
)

var version = "0.1.0"

const (
	docsURL = "https://github.com/joaodrp/gws-guard#readme"

	exitOK       = 0
	exitRuntime  = 1
	exitUsage    = 2
	exitAuth     = 3
	exitNotFound = 4
	exitSIGINT   = 130
	exitSIGTERM  = 143
)

type cliError struct {
	Code      string `json:"code"`
	ExitCode  int    `json:"exit_code"`
	Message   string `json:"message"`
	Run       string `json:"run,omitempty"`
	Retryable bool   `json:"retryable"`
}

func (e *cliError) Error() string { return e.Message }

type globalOpts struct {
	configPath string
	socketPath string
	account    string
	jsonOut    bool
	timeout    time.Duration
}

func main() {
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var caughtSig atomic.Value
	go func() {
		if s, ok := <-sigCh; ok {
			caughtSig.Store(s)
			cancel()
		}
		// Second signal exits immediately even if blocked in a TTY syscall.
		if s, ok := <-sigCh; ok {
			if s == syscall.SIGTERM {
				os.Exit(exitSIGTERM)
			}
			os.Exit(exitSIGINT)
		}
	}()

	opts := &globalOpts{}
	root := newRootCmd(opts)
	root.SetContext(ctx)

	err := root.Execute()
	if s, ok := caughtSig.Load().(os.Signal); ok && s != nil {
		if s == syscall.SIGTERM {
			os.Exit(exitSIGTERM)
		}
		os.Exit(exitSIGINT)
	}
	if err == nil {
		return
	}
	asJSON := opts.jsonOut || hasJSONFlag(os.Args[1:])
	ce := classifyError(err)
	writeCLIError(root.ErrOrStderr(), ce, asJSON)
	os.Exit(ce.ExitCode)
}

func hasJSONFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "--json" || a == "--json=true" {
			return true
		}
	}
	return false
}

func newRootCmd(opts *globalOpts) *cobra.Command {
	root := &cobra.Command{
		Use:   "gws-guard",
		Short: "Guarded Google Workspace MCP proxy and CLI",
		Long: "gws-guard proxies Gmail and Google Calendar with hard OAuth scope\n" +
			"allowlists, fail-closed 2FA/password-reset quarantine, and prompt-injection\n" +
			"sanitization.\n\nDocs: " + docsURL,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}

	pf := root.PersistentFlags()
	pf.StringVar(&opts.configPath, "config", os.Getenv("GWS_GUARD_CONFIG"), "Path to config.toml (env: GWS_GUARD_CONFIG)")
	pf.StringVar(&opts.socketPath, "socket", os.Getenv("GWS_GUARD_SOCKET"), "Daemon Unix domain socket path (env: GWS_GUARD_SOCKET)")
	pf.StringVar(&opts.account, "account", os.Getenv("GWS_GUARD_ACCOUNT"), "Account name (env: GWS_GUARD_ACCOUNT; auto-selected if only one)")
	pf.BoolVar(&opts.jsonOut, "json", false, "Emit machine-readable JSON on stdout (and JSON errors on stderr)")
	pf.DurationVar(&opts.timeout, "timeout", 30*time.Second, "Timeout for daemon/upstream requests")

	// Reject unknown commands/flags with semantic exit code 2.
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return &cliError{Code: "INVALID_USAGE", ExitCode: exitUsage, Message: err.Error(), Run: "gws-guard --help"}
	})

	root.AddGroup(
		&cobra.Group{ID: "runtime", Title: "MCP & Daemon Commands:"},
		&cobra.Group{ID: "services", Title: "Service Commands:"},
		&cobra.Group{ID: "setup", Title: "Setup & Diagnostics:"},
	)

	addGrouped := func(groupID string, cmds ...*cobra.Command) {
		for _, c := range cmds {
			c.GroupID = groupID
			root.AddCommand(c)
		}
	}
	addGrouped("runtime", newServeCmd(opts), newDaemonCmd(opts), newConnectCmd(opts))
	addGrouped("services", newGmailCmd(opts), newCalendarCmd(opts))
	addGrouped("setup", newAuthCmd(opts), newApproveCmd(opts), newDoctorCmd(opts))
	root.AddCommand(newVersionCmd(opts))
	return root
}

func newServeCmd(opts *globalOpts) *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Run MCP server over stdio",
		Example: "  gws-guard serve\n" +
			"  gws-guard serve --config ~/.config/gws-guard/config.toml",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := core.LoadConfig(opts.configPath)
			if err != nil {
				return err
			}
			srv, err := buildServer(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			return core.ServeStdio(cmd.Context(), srv)
		},
	}
}

func newDaemonCmd(opts *globalOpts) *cobra.Command {
	return &cobra.Command{
		Use:   "daemon",
		Short: "Run hardened Unix domain socket daemon",
		Example: "  gws-guard daemon\n" +
			"  gws-guard daemon --socket /run/user/1000/gws-guard.sock",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := core.LoadConfig(opts.configPath)
			if err != nil {
				return err
			}
			if opts.socketPath != "" {
				cfg.SocketPath = opts.socketPath
			}
			audit := core.NewAuditLogger(cfg.AuditLogPath)
			guards, err := buildGuards(cmd.Context(), cfg, audit)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "gws-guard daemon %s listening on %s\n", version, cfg.SocketPath)
			return core.ServeUnixSocket(cmd.Context(), cfg.SocketPath, func(_ int) *mcp.Server {
				s := mcp.NewServer(&mcp.Implementation{Name: "gws-guard", Version: version}, nil)
				for _, g := range guards {
					g.RegisterTools(s)
				}
				return s
			}, audit)
		},
	}
}

func newConnectCmd(opts *globalOpts) *cobra.Command {
	return &cobra.Command{
		Use:   "connect",
		Short: "Bridge MCP stdio to a running Unix-socket daemon",
		Example: "  gws-guard connect\n" +
			"  gws-guard connect --socket ~/.local/state/gws-guard/run/gws-guard.sock",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			target, err := resolveSocket(opts.socketPath, opts.configPath)
			if err != nil {
				return err
			}
			return core.ConnectUnixSocket(cmd.Context(), target)
		},
	}
}

func newAuthCmd(opts *globalOpts) *cobra.Command {
	var service string
	var clientSecretStdin bool
	cmd := &cobra.Command{
		Use:   "auth",
		Short: "Authorize an account/service via OAuth2 PKCE",
		Example: "  gws-guard auth --account personal --service gmail\n" +
			"  gws-guard auth --account personal --service calendar\n" +
			"  printf '%s' \"$SECRET\" | gws-guard auth --account personal --service gmail --client-secret-stdin",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if opts.account == "" || service == "" {
				return &cliError{
					Code:     "INVALID_USAGE",
					ExitCode: exitUsage,
					Message:  "--account and --service (gmail|calendar) are required",
					Run:      "gws-guard auth --account <name> --service gmail",
				}
			}
			cfg, err := core.LoadConfig(opts.configPath)
			if err != nil {
				return err
			}
			acc, ok := cfg.Accounts[opts.account]
			if !ok {
				return &cliError{
					Code:     "NOT_FOUND",
					ExitCode: exitNotFound,
					Message:  fmt.Sprintf("account %q not found in config", opts.account),
				}
			}
			store := core.NewTokenStoreWithMode(cfg.DataDir, cfg.TokenStore)

			var clientID, clientSecretEnv string
			var scopes []string
			switch service {
			case "gmail":
				if acc.Gmail == nil || !acc.Gmail.Enabled {
					return fmt.Errorf("gmail is not enabled for account %q", opts.account)
				}
				clientID = acc.Gmail.ClientID
				clientSecretEnv = acc.Gmail.ClientSecretEnv
				scopes = gmail.RequiredScopes(acc.Gmail)
			case "calendar":
				if acc.Calendar == nil || !acc.Calendar.Enabled {
					return fmt.Errorf("calendar is not enabled for account %q", opts.account)
				}
				clientID = acc.Calendar.ClientID
				clientSecretEnv = acc.Calendar.ClientSecretEnv
				scopes = calendar.RequiredScopes(acc.Calendar)
			default:
				return &cliError{
					Code:     "INVALID_USAGE",
					ExitCode: exitUsage,
					Message:  fmt.Sprintf("unsupported service %q (expected gmail or calendar)", service),
				}
			}

			var clientSecret string
			if clientSecretStdin {
				var rerr error
				clientSecret, rerr = readClientSecret(cmd.InOrStdin(), cmd.ErrOrStderr())
				if rerr != nil {
					return rerr
				}
				if err := store.SaveClientSecret(opts.account, service, clientSecret); err != nil {
					return &cliError{Code: "AUTH_FAILED", ExitCode: exitAuth, Message: err.Error()}
				}
			} else {
				clientSecret = store.ResolveClientSecret(opts.account, service, clientSecretEnv)
			}

			st, err := core.RunPKCEAuthFlow(cmd.Context(), store, opts.account, service, clientID, clientSecret, scopes, nil)
			if err != nil {
				return &cliError{Code: "AUTH_FAILED", ExitCode: exitAuth, Message: err.Error()}
			}
			if opts.jsonOut {
				return writeJSON(cmd.OutOrStdout(), map[string]any{
					"account":        opts.account,
					"service":        service,
					"granted_scopes": st.GrantedScopes,
				})
			}
			stOut := newStyler(cmd.OutOrStdout())
			fmt.Fprintf(cmd.OutOrStdout(), "%s %s %s\n",
				stOut.badge("OK"),
				stOut.bold(fmt.Sprintf("authorized %s/%s", opts.account, service)),
				stOut.dim(fmt.Sprintf("(%d scopes)", len(st.GrantedScopes))),
			)
			return nil
		},
	}
	cmd.Flags().StringVar(&service, "service", "", "Service to authorize: gmail or calendar")
	cmd.Flags().BoolVar(&clientSecretStdin, "client-secret-stdin", false, "Read OAuth client secret from stdin and store it in the OS keychain")
	return cmd
}

func newApproveCmd(opts *globalOpts) *cobra.Command {
	var service string
	cmd := &cobra.Command{
		Use:   "approve",
		Short: "Complete one-time interactive Google MCP tool approvals",
		Example: "  gws-guard approve --account business --service gmail\n" +
			"  gws-guard approve --account business --service calendar",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if opts.account == "" || service == "" {
				return &cliError{
					Code:     "INVALID_USAGE",
					ExitCode: exitUsage,
					Message:  "--account and --service (gmail|calendar) are required",
					Run:      "gws-guard approve --account <name> --service gmail",
				}
			}
			inFile, ok := cmd.InOrStdin().(*os.File)
			if !ok || !term.IsTerminal(int(inFile.Fd())) {
				return &cliError{
					Code:     "INVALID_USAGE",
					ExitCode: exitUsage,
					Message:  "gws-guard approve requires an interactive terminal (human approval cannot be automated)",
				}
			}
			cfg, err := core.LoadConfig(opts.configPath)
			if err != nil {
				return err
			}
			acc, ok := cfg.Accounts[opts.account]
			if !ok {
				return &cliError{Code: "NOT_FOUND", ExitCode: exitNotFound, Message: fmt.Sprintf("account %q not found in config", opts.account)}
			}
			ctx, cancel := withTimeout(cmd.Context(), &globalOpts{timeout: 5 * time.Minute})
			defer cancel()

			store := core.NewTokenStoreWithMode(cfg.DataDir, cfg.TokenStore)
			lines := startLineReader(inFile)
			stErr := newStyler(cmd.ErrOrStderr())
			stOut := newStyler(cmd.OutOrStdout())
			promptFn := func(p core.ElicitationPrompt) (string, bool, error) {
				errW := cmd.ErrOrStderr()
				safeTool := core.StripInvisibleUnicode(p.Tool)
				safeMsg := core.StripInvisibleUnicode(p.Message)
				safeQuestion := core.StripInvisibleUnicode(p.Question)
				fmt.Fprintf(errW, "\n%s %s\n",
					stErr.boldCyan("Google Workspace MCP Approval"),
					stErr.dim(fmt.Sprintf("(%s/%s: %s)", opts.account, service, safeTool)),
				)
				if safeMsg != "" {
					fmt.Fprintf(errW, "%s\n\n", stErr.formatPromptMarkdown(safeMsg))
				}
				if safeQuestion != "" {
					fmt.Fprintf(errW, "%s\n", stErr.bold(safeQuestion))
				}
				for i, lbl := range p.Labels {
					num := fmt.Sprintf("[%d]", i+1)
					val := p.Values[i]
					safeLbl := core.StripInvisibleUnicode(lbl)
					safeVal := core.StripInvisibleUnicode(val)
					if val == "ALLOW_TOOL_ALWAYS" {
						fmt.Fprintf(errW, "  %s %s %s\n",
							stErr.boldGreen(num),
							stErr.bold(safeLbl),
							stErr.green("("+safeVal+" - recommended)"),
						)
					} else {
						fmt.Fprintf(errW, "  %s %s %s\n",
							stErr.cyan(num),
							safeLbl,
							stErr.dim("("+safeVal+")"),
						)
					}
				}
				for {
					fmt.Fprintf(errW, "%s ", stErr.bold(fmt.Sprintf("Select 1-%d (or 'q' to decline):", len(p.Values))))
					line, ok, rerr := readPromptLine(ctx, lines)
					if rerr != nil {
						fmt.Fprintln(errW)
						return "", false, rerr
					}
					if !ok {
						return "", false, nil
					}
					ans := strings.TrimSpace(line)
					if ans == "" || strings.EqualFold(ans, "q") {
						return "", false, nil
					}
					idx, perr := strconv.Atoi(ans)
					if perr == nil && idx >= 1 && idx <= len(p.Values) {
						return p.Values[idx-1], true, nil
					}
					fmt.Fprintf(errW, "%s\n", stErr.yellow(fmt.Sprintf("Invalid choice %q.", ans)))
				}
			}

			writeApprovePreamble(cmd.ErrOrStderr(), opts.account, service)

			switch service {
			case "gmail":
				if acc.Gmail == nil || !acc.Gmail.Enabled {
					return fmt.Errorf("gmail is not enabled for account %q", opts.account)
				}
				req := gmail.RequiredScopes(acc.Gmail)
				oauthCfg := &oauth2.Config{
					ClientID:     acc.Gmail.ClientID,
					ClientSecret: store.ResolveClientSecret(opts.account, "gmail", acc.Gmail.ClientSecretEnv),
					Endpoint:     google.Endpoint,
					Scopes:       req,
				}
				ts, err := store.TokenSource(ctx, oauthCfg, opts.account, "gmail", req, nil)
				if err != nil {
					return &cliError{Code: "AUTH_REQUIRED", ExitCode: exitAuth, Message: err.Error(), Run: fmt.Sprintf("gws-guard auth --account %s --service gmail", opts.account)}
				}
				hc := core.NewJailedHTTPClient(core.DefaultApproveRules("gmailmcp.googleapis.com"), ts)
				endpoint := "https://gmailmcp.googleapis.com/mcp/v1"

				res, prompted, err := core.CallToolWithElicitation(ctx, hc, endpoint, version, "search_threads", map[string]any{"query": "in:inbox", "pageSize": 1}, promptFn)
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s/gmail\t%s %s\n", stOut.badge("OK"), opts.account, stOut.bold("search_threads"), stOut.dim(fmt.Sprintf("(prompted=%t)", prompted)))

				if arr, _ := res["threads"].([]any); len(arr) > 0 {
					if m, _ := arr[0].(map[string]any); m != nil {
						tid, _ := m["id"].(string)
						if tid == "" {
							tid, _ = m["threadId"].(string)
						}
						if tid != "" {
							thRes, thP, err := core.CallToolWithElicitation(ctx, hc, endpoint, version, "get_thread", map[string]any{"threadId": tid, "messageFormat": "FULL_CONTENT"}, promptFn)
							if err != nil {
								return err
							}
							fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s/gmail\t%s %s\n", stOut.badge("OK"), opts.account, stOut.bold("get_thread"), stOut.dim(fmt.Sprintf("(prompted=%t)", thP)))
							if msgs, _ := thRes["messages"].([]any); len(msgs) > 0 {
								if mm, _ := msgs[0].(map[string]any); mm != nil {
									mid, _ := mm["id"].(string)
									if mid == "" {
										mid, _ = mm["messageId"].(string)
									}
									if mid != "" {
										_, mP, err := core.CallToolWithElicitation(ctx, hc, endpoint, version, "get_message", map[string]any{"messageId": mid, "messageFormat": "FULL_CONTENT"}, promptFn)
										if err != nil {
											return err
										}
										fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s/gmail\t%s %s\n", stOut.badge("OK"), opts.account, stOut.bold("get_message"), stOut.dim(fmt.Sprintf("(prompted=%t)", mP)))
									}
								}
							}
						}
					}
				}
			case "calendar":
				if acc.Calendar == nil || !acc.Calendar.Enabled {
					return fmt.Errorf("calendar is not enabled for account %q", opts.account)
				}
				req := calendar.RequiredScopes(acc.Calendar)
				oauthCfg := &oauth2.Config{
					ClientID:     acc.Calendar.ClientID,
					ClientSecret: store.ResolveClientSecret(opts.account, "calendar", acc.Calendar.ClientSecretEnv),
					Endpoint:     google.Endpoint,
					Scopes:       req,
				}
				ts, err := store.TokenSource(ctx, oauthCfg, opts.account, "calendar", req, nil)
				if err != nil {
					return &cliError{Code: "AUTH_REQUIRED", ExitCode: exitAuth, Message: err.Error(), Run: fmt.Sprintf("gws-guard auth --account %s --service calendar", opts.account)}
				}
				hc := core.NewJailedHTTPClient(core.DefaultApproveRules("calendarmcp.googleapis.com"), ts)
				endpoint := "https://calendarmcp.googleapis.com/mcp/v1"

				_, calP, err := core.CallToolWithElicitation(ctx, hc, endpoint, version, "list_calendars", map[string]any{}, promptFn)
				if err != nil {
					lowErr := strings.ToLower(err.Error())
					if strings.Contains(lowErr, "dlp") || strings.Contains(lowErr, "grounding policies") {
						fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s/calendar\t%s\n", stOut.badge("WARN"), opts.account, stOut.yellow("list_calendars blocked by Google Calendar DLP (shared/subscribed external calendar); continuing with primary"))
					} else {
						return err
					}
				} else {
					fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s/calendar\t%s %s\n", stOut.badge("OK"), opts.account, stOut.bold("list_calendars"), stOut.dim(fmt.Sprintf("(prompted=%t)", calP)))
				}

				evRes, evP, err := core.CallToolWithElicitation(ctx, hc, endpoint, version, "list_events", map[string]any{"calendarId": "primary", "pageSize": 1}, promptFn)
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s/calendar\t%s %s\n", stOut.badge("OK"), opts.account, stOut.bold("list_events"), stOut.dim(fmt.Sprintf("(prompted=%t)", evP)))
				if evs, _ := evRes["events"].([]any); len(evs) > 0 {
					if em, _ := evs[0].(map[string]any); em != nil {
						eid, _ := em["id"].(string)
						if eid == "" {
							eid, _ = em["eventId"].(string)
						}
						if eid != "" {
							_, geP, err := core.CallToolWithElicitation(ctx, hc, endpoint, version, "get_event", map[string]any{"calendarId": "primary", "eventId": eid}, promptFn)
							if err != nil {
								return err
							}
							fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s/calendar\t%s %s\n", stOut.badge("OK"), opts.account, stOut.bold("get_event"), stOut.dim(fmt.Sprintf("(prompted=%t)", geP)))
						}
					}
				}
			default:
				return &cliError{Code: "INVALID_USAGE", ExitCode: exitUsage, Message: fmt.Sprintf("unsupported service %q (expected gmail or calendar)", service)}
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "\n%s %s\n", stErr.dim("Review or revoke saved approvals anytime at"), stErr.cyan("https://studio.workspace.google.com/settings"))
			return nil
		},
	}
	cmd.Flags().StringVar(&service, "service", "", "Service to approve: gmail or calendar")
	return cmd
}

func newDoctorCmd(opts *globalOpts) *cobra.Command {
	var offline bool
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Verify config, OAuth tokens, and exact scopes",
		Example: "  gws-guard doctor\n" +
			"  gws-guard doctor --offline\n" +
			"  gws-guard doctor --json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := core.LoadConfig(opts.configPath)
			if err != nil {
				return err
			}
			store := core.NewTokenStoreWithMode(cfg.DataDir, cfg.TokenStore)
			type checkResult struct {
				Account string   `json:"account"`
				Service string   `json:"service"`
				Status  string   `json:"status"`
				Mode    string   `json:"mode,omitempty"`
				Scopes  []string `json:"scopes,omitempty"`
				Error   string   `json:"error,omitempty"`
			}
			results := make([]checkResult, 0)
			var outRows, outStyled [][]string
			stOut := newStyler(cmd.OutOrStdout())
			stErr := newStyler(cmd.ErrOrStderr())
			failed := false
			checkMode := "live"
			if offline {
				checkMode = "offline"
			}
			check := func(name, svc string, req []string, expectedClientID, secretEnv string) {
				var st *core.StoredToken
				var err error
				if offline {
					st, err = store.Load(name, svc, req, nil)
					if err == nil && (expectedClientID == "" || st.ClientID == "" || st.ClientID != expectedClientID) {
						err = errors.New("stored token client_id missing or mismatch")
					}
				} else {
					ctx, cancel := withTimeout(cmd.Context(), opts)
					defer cancel()
					oauthCfg := &oauth2.Config{
						ClientID:     expectedClientID,
						ClientSecret: store.ResolveClientSecret(name, svc, secretEnv),
						Endpoint:     google.Endpoint,
						Scopes:       req,
					}
					st, err = store.VerifyStoredTokenLive(ctx, oauthCfg, name, svc, req, nil)
				}
				target := name + "/" + svc
				if err != nil {
					failed = true
					results = append(results, checkResult{Account: name, Service: svc, Status: "fail", Mode: checkMode, Error: err.Error()})
					if !opts.jsonOut {
						if isWriterTTY(cmd.OutOrStdout()) {
							outRows = append(outRows, []string{"FAIL", target, err.Error()})
							outStyled = append(outStyled, []string{stOut.badge("FAIL"), stOut.bold(target), stOut.red(err.Error())})
						} else {
							fmt.Fprintf(cmd.ErrOrStderr(), "%s\t%s\t%v\n", stErr.badge("FAIL"), target, err)
						}
					}
					return
				}
				results = append(results, checkResult{Account: name, Service: svc, Status: "ok", Mode: checkMode, Scopes: st.GrantedScopes})
				if !opts.jsonOut {
					scopeList := strings.Join(st.GrantedScopes, ",")
					outRows = append(outRows, []string{"OK", target, scopeList})
					outStyled = append(outStyled, []string{stOut.badge("OK"), stOut.bold(target), stOut.dim(scopeList)})
				}
			}
			names := make([]string, 0, len(cfg.Accounts))
			for name := range cfg.Accounts {
				names = append(names, name)
			}
			sort.Strings(names)
			anyAttachments := false
			for _, name := range names {
				acc := cfg.Accounts[name]
				if acc.Gmail != nil && acc.Gmail.Enabled {
					if acc.Gmail.AllowAttachments {
						anyAttachments = true
					}
					check(name, "gmail", gmail.RequiredScopes(acc.Gmail), acc.Gmail.ClientID, acc.Gmail.ClientSecretEnv)
				}
				if acc.Calendar != nil && acc.Calendar.Enabled {
					check(name, "calendar", calendar.RequiredScopes(acc.Calendar), acc.Calendar.ClientID, acc.Calendar.ClientSecretEnv)
				}
			}
			if anyAttachments {
				if bin, err := exec.LookPath("pdftotext"); err != nil {
					msg := "pdftotext not found (install poppler for PDF attachments: brew install poppler / apt install poppler-utils / pacman -S poppler)"
					results = append(results, checkResult{Account: "deps", Service: "pdftotext", Status: "warn", Error: msg})
					if !opts.jsonOut {
						if isWriterTTY(cmd.OutOrStdout()) {
							outRows = append(outRows, []string{"WARN", "deps/pdftotext", msg})
							outStyled = append(outStyled, []string{stOut.badge("WARN"), stOut.bold("deps/pdftotext"), stOut.yellow(msg)})
						} else {
							fmt.Fprintf(cmd.ErrOrStderr(), "%s\tdeps/pdftotext\t%s\n", stErr.badge("WARN"), msg)
						}
					}
				} else {
					results = append(results, checkResult{Account: "deps", Service: "pdftotext", Status: "ok"})
					if !opts.jsonOut {
						outRows = append(outRows, []string{"OK", "deps/pdftotext", bin})
						outStyled = append(outStyled, []string{stOut.badge("OK"), stOut.bold("deps/pdftotext"), stOut.dim(bin)})
					}
				}
			}
			if !opts.jsonOut && len(outRows) > 0 {
				writeTable(cmd.OutOrStdout(), outRows, outStyled)
			}
			if opts.jsonOut {
				if jerr := writeJSON(cmd.OutOrStdout(), map[string]any{"checks": results, "mode": checkMode, "ok": !failed}); jerr != nil {
					return jerr
				}
			}
			if failed {
				return &cliError{
					Code:     "AUTH_CHECK_FAILED",
					ExitCode: exitAuth,
					Message:  "one or more accounts failed doctor checks",
					Run:      "gws-guard auth --account <name> --service <gmail|calendar>",
				}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&offline, "offline", false, "Check local token metadata/scopes only without calling Google tokeninfo")
	return cmd
}

func newVersionCmd(opts *globalOpts) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print gws-guard version",
		Example: "  gws-guard version\n" +
			"  gws-guard version --json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if opts.jsonOut {
				return writeJSON(cmd.OutOrStdout(), map[string]string{"name": "gws-guard", "version": version})
			}
			fmt.Fprintf(cmd.OutOrStdout(), "gws-guard %s\n", version)
			return nil
		},
	}
}

// --- Wiring ---

type routerUpstream struct {
	byAccount map[string]*core.MCPAccountUpstream
}

func (r *routerUpstream) CallTool(ctx context.Context, account, tool string, args map[string]any) (map[string]any, error) {
	u, ok := r.byAccount[account]
	if !ok {
		return nil, fmt.Errorf("no upstream configured for account %q", account)
	}
	return u.CallTool(ctx, tool, args)
}

func (r *routerUpstream) FetchAttachment(ctx context.Context, account, messageID, attachmentID string, maxBytes int64) ([]byte, error) {
	u, ok := r.byAccount[account]
	if !ok {
		return nil, fmt.Errorf("no upstream configured for account %q", account)
	}
	return u.FetchGmailAttachment(ctx, messageID, attachmentID, maxBytes)
}

func buildServer(ctx context.Context, cfg *core.Config) (*mcp.Server, error) {
	audit := core.NewAuditLogger(cfg.AuditLogPath)
	guards, err := buildGuards(ctx, cfg, audit)
	if err != nil {
		return nil, err
	}
	s := mcp.NewServer(&mcp.Implementation{Name: "gws-guard", Version: version}, nil)
	for _, g := range guards {
		g.RegisterTools(s)
	}
	return s, nil
}

func buildGuards(ctx context.Context, cfg *core.Config, audit *core.AuditLogger) ([]core.ServiceGuard, error) {
	store := core.NewTokenStoreWithMode(cfg.DataDir, cfg.TokenStore)
	limiter := core.NewRateLimiter()

	gmailUpstreams := &routerUpstream{byAccount: make(map[string]*core.MCPAccountUpstream)}
	calUpstreams := &routerUpstream{byAccount: make(map[string]*core.MCPAccountUpstream)}

	for name, acc := range cfg.Accounts {
		if acc.Gmail != nil && acc.Gmail.Enabled {
			req := gmail.RequiredScopes(acc.Gmail)
			oauthCfg := &oauth2.Config{
				ClientID:     acc.Gmail.ClientID,
				ClientSecret: store.ResolveClientSecret(name, "gmail", acc.Gmail.ClientSecretEnv),
				Endpoint:     google.Endpoint,
				Scopes:       req,
			}
			ts, err := store.TokenSource(ctx, oauthCfg, name, "gmail", req, nil)
			if err != nil {
				return nil, &cliError{
					Code:     "AUTH_REQUIRED",
					ExitCode: exitAuth,
					Message:  fmt.Sprintf("load %s/gmail token: %v", name, err),
					Run:      fmt.Sprintf("gws-guard auth --account %s --service gmail", name),
				}
			}
			gmailUpstreams.byAccount[name] = &core.MCPAccountUpstream{
				Endpoint:      acc.Gmail.Endpoint,
				HTTPClient:    core.NewJailedHTTPClient(core.DefaultGmailRules(), ts),
				ClientVersion: version,
			}
		}
		if acc.Calendar != nil && acc.Calendar.Enabled {
			req := calendar.RequiredScopes(acc.Calendar)
			oauthCfg := &oauth2.Config{
				ClientID:     acc.Calendar.ClientID,
				ClientSecret: store.ResolveClientSecret(name, "calendar", acc.Calendar.ClientSecretEnv),
				Endpoint:     google.Endpoint,
				Scopes:       req,
			}
			ts, err := store.TokenSource(ctx, oauthCfg, name, "calendar", req, nil)
			if err != nil {
				return nil, &cliError{
					Code:     "AUTH_REQUIRED",
					ExitCode: exitAuth,
					Message:  fmt.Sprintf("load %s/calendar token: %v", name, err),
					Run:      fmt.Sprintf("gws-guard auth --account %s --service calendar", name),
				}
			}
			calUpstreams.byAccount[name] = &core.MCPAccountUpstream{
				Endpoint:      acc.Calendar.Endpoint,
				HTTPClient:    core.NewJailedHTTPClient(core.DefaultCalendarRules(), ts),
				ClientVersion: version,
			}
		}
	}

	return []core.ServiceGuard{
		gmail.NewGuard(cfg, gmailUpstreams, gmailUpstreams, audit, limiter),
		calendar.NewGuard(cfg, calUpstreams, audit, limiter),
	}, nil
}

var approveRunRe = regexp.MustCompile(`^Google Workspace MCP (?:withheld results \(DATA_PROTECTION_POLICY\)|blocked Calendar access \(DLP/approval required\)); run: gws-guard approve --account ([A-Za-z0-9_.-]+) --service (gmail|calendar)$`)

func classifyError(err error) *cliError {
	var ce *cliError
	if errors.As(err, &ce) {
		return ce
	}
	msg := err.Error()
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "unknown command") || strings.Contains(low, "unknown flag") ||
		strings.Contains(low, "accepts ") && strings.Contains(low, "arg(s)") ||
		strings.Contains(low, "required flag"):
		return &cliError{Code: "INVALID_USAGE", ExitCode: exitUsage, Message: msg, Run: "gws-guard --help"}
	case strings.Contains(low, "not found"):
		return &cliError{Code: "NOT_FOUND", ExitCode: exitNotFound, Message: msg}
	case approveRunRe.MatchString(msg):
		m := approveRunRe.FindStringSubmatch(msg)
		return &cliError{
			Code:     "APPROVAL_REQUIRED",
			ExitCode: exitAuth,
			Message:  msg,
			Run:      fmt.Sprintf("gws-guard approve --account %s --service %s", m[1], m[2]),
		}
	case strings.Contains(low, "oauth") || strings.Contains(low, "scope") || strings.Contains(low, "token"):
		return &cliError{Code: "AUTH_ERROR", ExitCode: exitAuth, Message: msg, Run: "gws-guard doctor"}
	default:
		return &cliError{Code: "RUNTIME_ERROR", ExitCode: exitRuntime, Message: msg}
	}
}

func writeCLIError(w io.Writer, ce *cliError, asJSON bool) {
	if asJSON {
		b, _ := json.Marshal(map[string]any{"error": ce})
		_, _ = fmt.Fprintln(w, string(b))
		return
	}
	st := newStyler(w)
	_, _ = fmt.Fprintf(w, "%s %s\n", st.boldRed("Error:"), ce.Message)
	if ce.Run != "" {
		_, _ = fmt.Fprintf(w, "%s %s\n", st.cyan("Run:"), st.bold(ce.Run))
	}
}

func writeJSON(w interface{ Write([]byte) (int, error) }, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(b))
	return err
}

type promptLine struct {
	text string
	err  error
}

func startLineReader(r io.Reader) <-chan promptLine {
	ch := make(chan promptLine, 1)
	go func() {
		defer close(ch)
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			ch <- promptLine{text: sc.Text()}
		}
		if err := sc.Err(); err != nil {
			ch <- promptLine{err: err}
		}
	}()
	return ch
}

func readPromptLine(ctx context.Context, lines <-chan promptLine) (string, bool, error) {
	select {
	case <-ctx.Done():
		return "", false, ctx.Err()
	case item, ok := <-lines:
		if !ok {
			return "", false, nil
		}
		if item.err != nil {
			return "", false, item.err
		}
		return item.text, true, nil
	}
}

func writeApprovePreamble(w io.Writer, account, service string) {
	st := newStyler(w)
	_, _ = fmt.Fprintf(w,
		"%s %s\n"+
			"%s\n"+
			"%s\n"+
			"%s %s %s %s\n",
		st.bold("Google Workspace MCP one-time approval for"),
		st.boldCyan(account+"/"+service),
		st.dim("- Workspace org accounts block external-sender reads on MCP until you approve each read tool."),
		st.dim("- Google triggers the prompt by quoting an example item from your account; nothing is stored or sent to an LLM."),
		st.dim("- Pick"),
		st.boldGreen("'Always allow this tool' (ALLOW_TOOL_ALWAYS)"),
		st.dim("for headless agent runs (valid 90 days; revoke at"),
		st.cyan("https://studio.workspace.google.com/settings")+st.dim(")."),
	)
}

func readClientSecret(in io.Reader, errW io.Writer) (string, error) {
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		_, _ = fmt.Fprint(errW, "OAuth client secret (hidden): ")
		b, err := term.ReadPassword(int(f.Fd()))
		_, _ = fmt.Fprintln(errW)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	b, err := readBoundedStdin(in, 8*1024, "client secret")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func readBoundedStdin(r io.Reader, maxBytes int64, label string) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, &cliError{
			Code:     "INVALID_USAGE",
			ExitCode: exitUsage,
			Message:  fmt.Sprintf("%s exceeds maximum size (%d bytes)", label, maxBytes),
		}
	}
	return b, nil
}
