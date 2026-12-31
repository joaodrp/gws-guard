package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/oauth2"
)

// AllowedHostRule defines an exact (host, method, path-regex) rule for outbound HTTP.
type AllowedHostRule struct {
	Host        string
	Methods     map[string]bool
	PathPattern *regexp.Regexp
}

// JailedTransport wraps http.RoundTripper and enforces an exact allowlist of
// HTTPS hosts, methods, and paths, plus bearer token injection.
type JailedTransport struct {
	Base        http.RoundTripper
	Rules       []AllowedHostRule
	TokenSource oauth2.TokenSource
}

func (jt *JailedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	closeBody := func() {
		if req.Body != nil {
			_ = req.Body.Close()
		}
	}
	if req.URL.Scheme != "https" {
		closeBody()
		return nil, fmt.Errorf("jailed transport: non-HTTPS scheme %q refused", req.URL.Scheme)
	}
	if req.Method == http.MethodDelete {
		closeBody()
		return nil, errors.New("jailed transport: HTTP DELETE is unconditionally refused")
	}
	if req.URL.RawQuery != "" {
		closeBody()
		return nil, errors.New("jailed transport: unexpected query string refused")
	}
	if req.Host != "" && !strings.EqualFold(req.Host, req.URL.Host) {
		closeBody()
		return nil, errors.New("jailed transport: Host header override refused")
	}
	allowed := false
	for _, r := range jt.Rules {
		if strings.EqualFold(req.URL.Host, r.Host) && r.Methods[req.Method] && r.PathPattern.MatchString(req.URL.Path) {
			allowed = true
			break
		}
	}
	if !allowed {
		closeBody()
		return nil, fmt.Errorf("jailed transport: %s https://%s%s refused by allowlist", req.Method, req.URL.Host, req.URL.Path)
	}

	clone := req.Clone(req.Context())
	if jt.TokenSource != nil {
		tok, err := jt.TokenSource.Token()
		if err != nil {
			return nil, fmt.Errorf("jailed transport: token: %w", err)
		}
		clone.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	}
	base := jt.Base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(clone)
}

// NewJailedHTTPClient returns an *http.Client with redirects disabled and strict allowlist enforcement.
func NewJailedHTTPClient(rules []AllowedHostRule, ts oauth2.TokenSource) *http.Client {
	return &http.Client{
		Timeout: 45 * time.Second,
		Transport: &JailedTransport{
			Base:        http.DefaultTransport,
			Rules:       rules,
			TokenSource: ts,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("jailed transport: HTTP redirects are disabled")
		},
	}
}

// DefaultGmailRules allows ONLY Google's official Gmail MCP self-mode endpoint
// and read-only attachment GET on gmail.googleapis.com.
func DefaultGmailRules() []AllowedHostRule {
	return []AllowedHostRule{
		{
			Host:        "gmailmcp.googleapis.com",
			Methods:     map[string]bool{http.MethodGet: true, http.MethodPost: true},
			PathPattern: regexp.MustCompile(`^/mcp/v1self$`),
		},
		{
			Host:        "gmail.googleapis.com",
			Methods:     map[string]bool{http.MethodGet: true},
			PathPattern: regexp.MustCompile(`^/gmail/v1/users/me/messages/[A-Za-z0-9_-]+/attachments/[A-Za-z0-9_-]+$`),
		},
	}
}

// DefaultCalendarRules allows ONLY Google's official Calendar MCP self-mode endpoint.
func DefaultCalendarRules() []AllowedHostRule {
	return []AllowedHostRule{
		{
			Host:        "calendarmcp.googleapis.com",
			Methods:     map[string]bool{http.MethodGet: true, http.MethodPost: true},
			PathPattern: regexp.MustCompile(`^/mcp/v1self$`),
		},
	}
}

// DefaultApproveRules allows ONLY POST to /mcp/v1 for the given MCP host during
// interactive human `gws-guard approve` form-elicitation sessions.
func DefaultApproveRules(host string) []AllowedHostRule {
	return []AllowedHostRule{
		{
			Host:        host,
			Methods:     map[string]bool{http.MethodPost: true},
			PathPattern: regexp.MustCompile(`^/mcp/v1$`),
		},
	}
}

// MCPAccountUpstream invokes an official Google Streamable HTTP MCP server for
// one account using stateless 2026-07-28 requests over a jailed *http.Client so
// saved ALLOW_TOOL_ALWAYS approvals are honored on /mcp/v1self.
type MCPAccountUpstream struct {
	Endpoint      string
	HTTPClient    *http.Client
	ClientVersion string

	nextID atomic.Int64
}

func (u *MCPAccountUpstream) CallTool(ctx context.Context, tool string, args map[string]any) (map[string]any, error) {
	reqID := u.nextID.Add(1)
	resObj, err := postMCPToolCall(ctx, u.HTTPClient, u.Endpoint, u.ClientVersion, reqID, tool, args, "", nil)
	if err != nil {
		return nil, err
	}
	if rt, _ := resObj["resultType"].(string); rt == "input_required" {
		return nil, ErrDataProtectionPolicy
	}
	if isErr, _ := resObj["isError"].(bool); isErr {
		return nil, classifyUpstreamErrorText(extractTextFromResult(resObj))
	}
	return extractJSONPayloadFromResult(resObj), nil
}

// ErrDataProtectionPolicy indicates Google's Workspace MCP server blocked a
// tool call due to DLP, grounding, or user-review approval policy.
var ErrDataProtectionPolicy = errors.New("upstream MCP blocked by data protection or grounding policy")

func classifyUpstreamErrorText(text string) error {
	low := strings.ToLower(text)
	if strings.Contains(low, "dlp") ||
		strings.Contains(low, "grounding policies") ||
		strings.Contains(low, "data_protection_policy") ||
		strings.Contains(low, "missingrequiredclientcapability") {
		return ErrDataProtectionPolicy
	}
	return errors.New("upstream MCP tool returned error")
}

func classifyUpstreamToolError(res *mcp.CallToolResult) error {
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			if err := classifyUpstreamErrorText(tc.Text); errors.Is(err, ErrDataProtectionPolicy) {
				return err
			}
		}
	}
	return errors.New("upstream MCP tool returned error")
}

// FetchGmailAttachment retrieves attachment bytes via the single allowlisted GET endpoint.
func (u *MCPAccountUpstream) FetchGmailAttachment(ctx context.Context, messageID, attachmentID string, maxBytes int64) ([]byte, error) {
	endpoint := fmt.Sprintf("https://gmail.googleapis.com/gmail/v1/users/me/messages/%s/attachments/%s", messageID, attachmentID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := u.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("attachment fetch HTTP %d", resp.StatusCode)
	}
	// Base64url expands bytes by ~4/3; bound JSON read accordingly.
	limit := (maxBytes*4)/3 + 4096
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("attachment exceeds max size (%d bytes)", maxBytes)
	}
	var payload struct {
		Data string `json:"data"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, err
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(payload.Data, "="))
	if err != nil {
		decoded, err = base64.URLEncoding.DecodeString(payload.Data)
		if err != nil {
			return nil, fmt.Errorf("decode attachment base64url: %w", err)
		}
	}
	if int64(len(decoded)) > maxBytes {
		return nil, fmt.Errorf("decoded attachment exceeds max size (%d bytes)", maxBytes)
	}
	return decoded, nil
}
