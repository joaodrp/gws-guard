package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/joaodrp/gws-guard/internal/core"
	"github.com/joaodrp/gws-guard/internal/services/calendar"
	"github.com/joaodrp/gws-guard/internal/services/gmail"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const version = "0.1.0"

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	cmd := os.Args[1]
	args := os.Args[2:]
	var err error
	switch cmd {
	case "serve":
		err = cmdServe(ctx, args)
	case "daemon":
		err = cmdDaemon(ctx, args)
	case "connect":
		err = cmdConnect(ctx, args)
	case "gmail":
		err = cmdGmail(ctx, args)
	case "calendar", "cal":
		err = cmdCalendar(ctx, args)
	case "auth":
		err = cmdAuth(ctx, args)
	case "doctor":
		err = cmdDoctor(args)
	case "version", "-v", "--version":
		fmt.Println("gws-guard", version)
		return
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		usage()
		os.Exit(2)
	}
	if err != nil {
		log.Fatalf("gws-guard %s: %v", cmd, err)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `gws-guard %s — guarded Google Workspace MCP proxy

Usage:
  gws-guard serve    [--config PATH]                     Run MCP server over stdio
  gws-guard daemon   [--config PATH] [--socket PATH]     Run hardened UDS daemon
  gws-guard connect  [--socket PATH] [--config PATH]     Thin stdio bridge to UDS daemon
  gws-guard gmail    <accounts|labels|search|get|thread|attachment|draft> [flags]
  gws-guard calendar <accounts|list|events|get> [flags]
  gws-guard auth     --account NAME --service gmail|calendar [--config PATH]
  gws-guard doctor   [--config PATH]                     Verify config and stored OAuth scopes
  gws-guard version
`, version)
}

func cmdServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", "", "Path to config.toml")
	_ = fs.Parse(args)

	cfg, err := core.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	srv, err := buildServer(ctx, cfg)
	if err != nil {
		return err
	}
	return core.ServeStdio(ctx, srv)
}

func cmdDaemon(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("daemon", flag.ExitOnError)
	cfgPath := fs.String("config", "", "Path to config.toml")
	sockPath := fs.String("socket", "", "Override Unix domain socket path")
	_ = fs.Parse(args)

	cfg, err := core.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if *sockPath != "" {
		cfg.SocketPath = *sockPath
	}
	audit := core.NewAuditLogger(cfg.AuditLogPath)
	// Pre-build shared upstreams & guards once; each UDS client gets its own MCP server wrapper.
	guards, err := buildGuards(ctx, cfg, audit)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "gws-guard daemon %s listening on %s\n", version, cfg.SocketPath)
	return core.ServeUnixSocket(ctx, cfg.SocketPath, func(_ int) *mcp.Server {
		s := mcp.NewServer(&mcp.Implementation{Name: "gws-guard", Version: version}, nil)
		for _, g := range guards {
			g.RegisterTools(s)
		}
		return s
	}, audit)
}

func cmdConnect(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("connect", flag.ExitOnError)
	sockPath := fs.String("socket", "", "Unix domain socket path")
	cfgPath := fs.String("config", "", "Path to config.toml (used if --socket omitted)")
	_ = fs.Parse(args)

	target := *sockPath
	if target == "" {
		cfg, err := core.LoadConfig(*cfgPath)
		if err != nil {
			return err
		}
		target = cfg.SocketPath
	}
	return core.ConnectUnixSocket(ctx, target)
}

func cmdAuth(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("auth", flag.ExitOnError)
	cfgPath := fs.String("config", "", "Path to config.toml")
	account := fs.String("account", "", "Account name from config.toml")
	service := fs.String("service", "", "Service: gmail or calendar")
	_ = fs.Parse(args)

	if *account == "" || *service == "" {
		return errors.New("--account and --service (gmail|calendar) are required")
	}
	cfg, err := core.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	acc, ok := cfg.Accounts[*account]
	if !ok {
		return fmt.Errorf("account %q not found in config", *account)
	}
	store := core.NewTokenStore(cfg.DataDir)

	var clientID, clientSecret string
	var scopes []string
	switch *service {
	case "gmail":
		if acc.Gmail == nil || !acc.Gmail.Enabled {
			return fmt.Errorf("gmail is not enabled for account %q", *account)
		}
		clientID = acc.Gmail.ClientID
		if acc.Gmail.ClientSecretEnv != "" {
			clientSecret = os.Getenv(acc.Gmail.ClientSecretEnv)
		}
		scopes = gmail.RequiredScopes(acc.Gmail)
	case "calendar":
		if acc.Calendar == nil || !acc.Calendar.Enabled {
			return fmt.Errorf("calendar is not enabled for account %q", *account)
		}
		clientID = acc.Calendar.ClientID
		if acc.Calendar.ClientSecretEnv != "" {
			clientSecret = os.Getenv(acc.Calendar.ClientSecretEnv)
		}
		scopes = calendar.RequiredScopes(acc.Calendar)
	default:
		return fmt.Errorf("unsupported service %q (expected gmail or calendar)", *service)
	}

	st, err := core.RunPKCEAuthFlow(ctx, store, *account, *service, clientID, clientSecret, scopes, nil)
	if err != nil {
		return err
	}
	fmt.Printf("Authorized %s/%s with verified scopes: %v\n", *account, *service, st.GrantedScopes)
	return nil
}

func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	cfgPath := fs.String("config", "", "Path to config.toml")
	_ = fs.Parse(args)

	cfg, err := core.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	store := core.NewTokenStore(cfg.DataDir)
	failed := false
	for name, acc := range cfg.Accounts {
		if acc.Gmail != nil && acc.Gmail.Enabled {
			req := gmail.RequiredScopes(acc.Gmail)
			if st, err := store.Load(name, "gmail", req, nil); err != nil {
				fmt.Printf("FAIL  %s/gmail: %v\n", name, err)
				failed = true
			} else {
				fmt.Printf("OK    %s/gmail: scopes=%v\n", name, st.GrantedScopes)
			}
		}
		if acc.Calendar != nil && acc.Calendar.Enabled {
			req := calendar.RequiredScopes(acc.Calendar)
			if st, err := store.Load(name, "calendar", req, nil); err != nil {
				fmt.Printf("FAIL  %s/calendar: %v\n", name, err)
				failed = true
			} else {
				fmt.Printf("OK    %s/calendar: scopes=%v\n", name, st.GrantedScopes)
			}
		}
	}
	if failed {
		return errors.New("one or more accounts failed doctor checks")
	}
	return nil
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
	store := core.NewTokenStore(cfg.DataDir)
	limiter := core.NewRateLimiter()

	gmailUpstreams := &routerUpstream{byAccount: make(map[string]*core.MCPAccountUpstream)}
	calUpstreams := &routerUpstream{byAccount: make(map[string]*core.MCPAccountUpstream)}

	for name, acc := range cfg.Accounts {
		if acc.Gmail != nil && acc.Gmail.Enabled {
			req := gmail.RequiredScopes(acc.Gmail)
			oauthCfg := &oauth2.Config{
				ClientID:     acc.Gmail.ClientID,
				ClientSecret: os.Getenv(acc.Gmail.ClientSecretEnv),
				Endpoint:     google.Endpoint,
				Scopes:       req,
			}
			ts, err := store.TokenSource(ctx, oauthCfg, name, "gmail", req, nil)
			if err != nil {
				return nil, fmt.Errorf("load %s/gmail token: %w", name, err)
			}
			gmailUpstreams.byAccount[name] = &core.MCPAccountUpstream{
				Endpoint:   acc.Gmail.Endpoint,
				HTTPClient: core.NewJailedHTTPClient(core.DefaultGmailRules(), ts),
			}
		}
		if acc.Calendar != nil && acc.Calendar.Enabled {
			req := calendar.RequiredScopes(acc.Calendar)
			oauthCfg := &oauth2.Config{
				ClientID:     acc.Calendar.ClientID,
				ClientSecret: os.Getenv(acc.Calendar.ClientSecretEnv),
				Endpoint:     google.Endpoint,
				Scopes:       req,
			}
			ts, err := store.TokenSource(ctx, oauthCfg, name, "calendar", req, nil)
			if err != nil {
				return nil, fmt.Errorf("load %s/calendar token: %w", name, err)
			}
			calUpstreams.byAccount[name] = &core.MCPAccountUpstream{
				Endpoint:   acc.Calendar.Endpoint,
				HTTPClient: core.NewJailedHTTPClient(core.DefaultCalendarRules(), ts),
			}
		}
	}

	return []core.ServiceGuard{
		gmail.NewGuard(cfg, gmailUpstreams, gmailUpstreams, audit, limiter),
		calendar.NewGuard(cfg, calUpstreams, audit, limiter),
	}, nil
}
