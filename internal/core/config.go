package core

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
)

// Config is the top-level gws-guard configuration loaded from TOML.
type Config struct {
	DataDir      string                    `toml:"data_dir"`
	AuditLogPath string                    `toml:"audit_log_path"`
	SocketPath   string                    `toml:"socket_path"`
	TokenStore   string                    `toml:"token_store"` // "auto" (default), "keyring", or "file"
	Accounts     map[string]*AccountConfig `toml:"accounts"`
}

// AccountConfig defines per-account service toggles and policies.
type AccountConfig struct {
	Label    string          `toml:"label"`
	Gmail    *GmailPolicy    `toml:"gmail"`
	Calendar *CalendarPolicy `toml:"calendar"`
}

// GmailPolicy controls read/draft/attachment/quarantine rules for one Gmail account.
type GmailPolicy struct {
	Enabled                bool     `toml:"enabled"`
	Endpoint               string   `toml:"endpoint"`
	ClientID               string   `toml:"client_id"`
	ClientSecretEnv        string   `toml:"client_secret_env"`
	AllowDrafts            bool     `toml:"allow_drafts"`
	AllowAttachments       bool     `toml:"allow_attachments"`
	AllowImageAttachments  bool     `toml:"allow_image_attachments"`
	MaxAttachmentBytes     int64    `toml:"max_attachment_bytes"`
	ExcludeLabel           string   `toml:"exclude_label"`
	BlockedSenders         []string `toml:"blocked_senders"`
	BlockedDomains         []string `toml:"blocked_domains"`
	AllowedDomains         []string `toml:"allowed_domains"`
	ExtraQuarantinePhrases []string `toml:"extra_quarantine_phrases"`
	MaxSearchResults       int      `toml:"max_search_results"`
	SearchRatePerMinute    float64  `toml:"search_rate_per_minute"`
	DraftRatePerMinute     float64  `toml:"draft_rate_per_minute"`
}

// CalendarPolicy controls read/write rules for one Google Calendar account.
type CalendarPolicy struct {
	Enabled          bool     `toml:"enabled"`
	Endpoint         string   `toml:"endpoint"`
	ClientID         string   `toml:"client_id"`
	ClientSecretEnv  string   `toml:"client_secret_env"`
	AllowWrites      bool     `toml:"allow_writes"`
	ExcludeCalendars []string `toml:"exclude_calendars"`
	MaxEvents        int      `toml:"max_events"`
}

const (
	DefaultGmailMCPEndpoint    = "https://gmailmcp.googleapis.com/mcp/v1self"
	DefaultCalendarMCPEndpoint = "https://calendarmcp.googleapis.com/mcp/v1self"
	DefaultMaxAttachmentBytes  = 10 * 1024 * 1024 // 10 MiB
)

// DefaultConfigPath returns ~/.config/gws-guard/config.toml.
func DefaultConfigPath() string {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "gws-guard", "config.toml")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "gws-guard", "config.toml")
}

var accountNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// LoadConfig reads, defaults, and validates a TOML configuration file.
// Unknown keys are rejected so misspelled security policies never fail open.
func LoadConfig(path string) (*Config, error) {
	if path == "" {
		path = DefaultConfigPath()
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	md, err := toml.Decode(string(raw), &cfg)
	if err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, 0, len(und))
		for _, k := range und {
			keys = append(keys, k.String())
		}
		return nil, fmt.Errorf("parse config %s: unknown key(s): %s", path, strings.Join(keys, ", "))
	}
	if err := cfg.applyDefaultsAndValidate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) applyDefaultsAndValidate() error {
	home, _ := os.UserHomeDir()
	if c.DataDir == "" {
		if xdg := os.Getenv("XDG_STATE_HOME"); xdg != "" {
			c.DataDir = filepath.Join(xdg, "gws-guard")
		} else {
			c.DataDir = filepath.Join(home, ".local", "state", "gws-guard")
		}
	}
	c.DataDir = expandHome(c.DataDir, home)
	if c.AuditLogPath == "" {
		c.AuditLogPath = filepath.Join(c.DataDir, "audit.jsonl")
	} else {
		c.AuditLogPath = expandHome(c.AuditLogPath, home)
	}
	if c.SocketPath == "" {
		c.SocketPath = filepath.Join(c.DataDir, "run", "gws-guard.sock")
	} else {
		c.SocketPath = expandHome(c.SocketPath, home)
	}
	if c.TokenStore == "" {
		c.TokenStore = "auto"
	}
	switch c.TokenStore {
	case "auto", "keyring", "file":
	default:
		return fmt.Errorf("invalid token_store %q (expected auto, keyring, or file)", c.TokenStore)
	}
	if len(c.Accounts) == 0 {
		return errors.New("config must define at least one [accounts.<name>] entry")
	}
	for name, acc := range c.Accounts {
		if !accountNameRe.MatchString(name) || strings.Contains(name, "..") {
			return fmt.Errorf("invalid account name %q (must match ^[A-Za-z0-9][A-Za-z0-9_.-]*$)", name)
		}
		if acc == nil {
			return fmt.Errorf("account %q is empty", name)
		}
		if acc.Gmail != nil && acc.Gmail.Enabled {
			g := acc.Gmail
			if strings.TrimSpace(g.ClientID) == "" {
				return fmt.Errorf("account %q gmail.client_id is required", name)
			}
			if g.Endpoint == "" {
				g.Endpoint = DefaultGmailMCPEndpoint
			}
			if g.ExcludeLabel == "" {
				g.ExcludeLabel = "No-LLM"
			}
			if g.MaxAttachmentBytes <= 0 || g.MaxAttachmentBytes > 25*1024*1024 {
				g.MaxAttachmentBytes = DefaultMaxAttachmentBytes
			}
			if g.MaxSearchResults <= 0 || g.MaxSearchResults > 20 {
				g.MaxSearchResults = 20
			}
			if g.SearchRatePerMinute <= 0 {
				g.SearchRatePerMinute = 20
			}
			if g.DraftRatePerMinute <= 0 {
				g.DraftRatePerMinute = 6
			}
			for i, p := range g.ExtraQuarantinePhrases {
				trimmed := strings.TrimSpace(p)
				if trimmed == "" {
					return fmt.Errorf("account %q gmail.extra_quarantine_phrases[%d] must not be blank", name, i)
				}
				g.ExtraQuarantinePhrases[i] = trimmed
			}
		}
		if acc.Calendar != nil && acc.Calendar.Enabled {
			cal := acc.Calendar
			if strings.TrimSpace(cal.ClientID) == "" {
				return fmt.Errorf("account %q calendar.client_id is required", name)
			}
			if cal.Endpoint == "" {
				cal.Endpoint = DefaultCalendarMCPEndpoint
			}
			if cal.MaxEvents <= 0 || cal.MaxEvents > 50 {
				cal.MaxEvents = 25
			}
		}
	}
	return nil
}

func expandHome(p, home string) string {
	if strings.HasPrefix(p, "~/") && home != "" {
		return filepath.Join(home, p[2:])
	}
	return p
}
