package gmail

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/joaodrp/gws-guard/internal/core"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	ScopeMessagesReadonly = "https://www.googleapis.com/auth/gmail.messages.readonly"
	ScopeLabelsReadonly   = "https://www.googleapis.com/auth/gmail.labels.readonly"
	ScopeDraftsCreate     = "https://www.googleapis.com/auth/gmail.drafts.create"

	// Indistinguishable error message returned for both missing and quarantined items.
	errNotFound = "message or thread not found"
)

// RequiredScopes returns the minimal server-enforced OAuth scopes for a Gmail policy.
func RequiredScopes(p *core.GmailPolicy) []string {
	scopes := []string{ScopeMessagesReadonly, ScopeLabelsReadonly}
	if p != nil && p.AllowDrafts {
		scopes = append(scopes, ScopeDraftsCreate)
	}
	return scopes
}

// Guard implements core.ServiceGuard for Gmail.
type Guard struct {
	accounts map[string]*core.GmailPolicy
	upstream core.UpstreamCaller
	attFetch core.AttachmentFetcher
	audit    *core.AuditLogger
	limiter  *core.RateLimiter

	labelMu        sync.Mutex
	excludeLabelID map[string]cachedLabel // account -> resolved Gmail label ID with TTL
}

type cachedLabel struct {
	id        string
	expiresAt time.Time
}

const labelCacheTTL = 5 * time.Minute

func NewGuard(cfg *core.Config, upstream core.UpstreamCaller, attFetch core.AttachmentFetcher, audit *core.AuditLogger, limiter *core.RateLimiter) *Guard {
	accs := make(map[string]*core.GmailPolicy)
	for name, acc := range cfg.Accounts {
		if acc != nil && acc.Gmail != nil && acc.Gmail.Enabled {
			accs[name] = acc.Gmail
		}
	}
	return &Guard{
		accounts:       accs,
		upstream:       upstream,
		attFetch:       attFetch,
		audit:          audit,
		limiter:        limiter,
		excludeLabelID: make(map[string]cachedLabel),
	}
}

func (g *Guard) Name() string { return "gmail" }

func (g *Guard) RegisterTools(s *mcp.Server) {
	if len(g.accounts) == 0 {
		return
	}
	mcp.AddTool(s, &mcp.Tool{
		Name:        "gmail_list_accounts",
		Description: "List configured Gmail accounts and their allowed capabilities.",
	}, g.handleListAccounts)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "gmail_list_labels",
		Description: "List Gmail labels for an account.",
	}, g.handleListLabels)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "gmail_search",
		Description: "Search a Gmail account live (automatically excludes sensitive/2FA/password-reset mail and drafts).",
	}, g.handleSearch)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "gmail_get_message",
		Description: "Read a single sanitized Gmail message by ID (returns not found if hidden/quarantined).",
	}, g.handleGetMessage)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "gmail_get_thread",
		Description: "Read a sanitized Gmail thread by ID (quarantined messages are omitted).",
	}, g.handleGetThread)

	anyAttachments := false
	anyDrafts := false
	for _, p := range g.accounts {
		if p.AllowAttachments {
			anyAttachments = true
		}
		if p.AllowDrafts {
			anyDrafts = true
		}
	}
	if anyAttachments {
		mcp.AddTool(s, &mcp.Tool{
			Name:        "gmail_get_attachment",
			Description: "Fetch and extract a safe attachment (PDF/text/Office/image) from a non-quarantined Gmail message.",
		}, g.handleGetAttachment)
	}
	if anyDrafts {
		mcp.AddTool(s, &mcp.Tool{
			Name:        "gmail_create_draft",
			Description: "Create a plain-text draft in Gmail (never sends; new drafts have no recipients; replies inherit thread recipients server-side).",
		}, g.handleCreateDraft)
	}
}

// --- Tool Input / Output types ---

type ListAccountsOut struct {
	Accounts []AccountSummary `json:"accounts"`
}

type AccountSummary struct {
	Account          string `json:"account"`
	AllowDrafts      bool   `json:"allow_drafts"`
	AllowAttachments bool   `json:"allow_attachments"`
}

type AccountIn struct {
	Account string `json:"account" jsonschema:"Configured account name (e.g. personal or business)"`
}

type LabelInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type ListLabelsOut struct {
	Labels []LabelInfo `json:"labels"`
}

type SearchIn struct {
	Account    string `json:"account" jsonschema:"Configured account name"`
	Query      string `json:"query" jsonschema:"Gmail search query (e.g. from:acme invoice)"`
	MaxResults int    `json:"max_results,omitempty" jsonschema:"Maximum messages to return (1-20)"`
}

type SearchHit struct {
	MessageID string `json:"message_id"`
	ThreadID  string `json:"thread_id"`
	From      string `json:"from"`
	Date      string `json:"date"`
	Subject   string `json:"subject"`
	Snippet   string `json:"snippet"`
}

type SearchOut struct {
	Messages []SearchHit `json:"messages"`
}

type GetMessageIn struct {
	Account   string `json:"account" jsonschema:"Configured account name"`
	MessageID string `json:"message_id" jsonschema:"Gmail message ID"`
}

type SanitizedMessage struct {
	MessageID   string           `json:"message_id"`
	ThreadID    string           `json:"thread_id"`
	From        string           `json:"from"`
	To          string           `json:"to,omitempty"`
	Date        string           `json:"date"`
	Subject     string           `json:"subject"`
	Body        string           `json:"body"`
	Attachments []AttachmentMeta `json:"attachments,omitempty"`
}

type GetThreadIn struct {
	Account  string `json:"account" jsonschema:"Configured account name"`
	ThreadID string `json:"thread_id" jsonschema:"Gmail thread ID"`
}

type SanitizedThread struct {
	ThreadID string             `json:"thread_id"`
	Messages []SanitizedMessage `json:"messages"`
}

type GetAttachmentIn struct {
	Account      string `json:"account" jsonschema:"Configured account name"`
	MessageID    string `json:"message_id" jsonschema:"Gmail message ID"`
	AttachmentID string `json:"attachment_id" jsonschema:"Attachment ID from gmail_get_message"`
}

type CreateDraftIn struct {
	Account          string `json:"account" jsonschema:"Configured account name"`
	Subject          string `json:"subject" jsonschema:"Plain-text subject line"`
	Body             string `json:"body" jsonschema:"Plain-text draft body"`
	ReplyToMessageID string `json:"reply_to_message_id,omitempty" jsonschema:"Optional message ID to reply to (recipients derived server-side)"`
}

type CreateDraftOut struct {
	DraftID string `json:"draft_id"`
	Notice  string `json:"notice"`
}

// --- Handlers ---

func (g *Guard) handleListAccounts(_ context.Context, _ *mcp.CallToolRequest, _ any) (*mcp.CallToolResult, ListAccountsOut, error) {
	names := make([]string, 0, len(g.accounts))
	for k := range g.accounts {
		names = append(names, k)
	}
	sort.Strings(names)
	out := ListAccountsOut{Accounts: make([]AccountSummary, 0, len(names))}
	for _, n := range names {
		p := g.accounts[n]
		out.Accounts = append(out.Accounts, AccountSummary{
			Account:          n,
			AllowDrafts:      p.AllowDrafts,
			AllowAttachments: p.AllowAttachments,
		})
	}
	return nil, out, nil
}

func (g *Guard) handleListLabels(ctx context.Context, _ *mcp.CallToolRequest, in AccountIn) (*mcp.CallToolResult, ListLabelsOut, error) {
	pol, err := g.policyFor(in.Account)
	if err != nil {
		return nil, ListLabelsOut{}, err
	}
	raw, err := g.upstream.CallTool(ctx, in.Account, "list_labels", map[string]any{})
	if err != nil {
		if errors.Is(err, core.ErrDataProtectionPolicy) {
			g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_list_labels", Outcome: "blocked", Reason: "data_protection_policy"})
			return nil, ListLabelsOut{}, gmailApprovalRequiredErr(in.Account)
		}
		return nil, ListLabelsOut{}, errors.New("upstream label list failed")
	}
	labels, err := parseLabels(raw)
	if err != nil {
		return nil, ListLabelsOut{}, errors.New("malformed upstream label list")
	}
	out := make([]LabelInfo, 0, len(labels))
	for _, l := range labels {
		if strings.EqualFold(l.Name, pol.ExcludeLabel) {
			continue // Do not expose the exclusion label itself.
		}
		out = append(out, LabelInfo{ID: l.ID, Name: core.StripInvisibleUnicode(l.Name)})
	}
	g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_list_labels", Outcome: "ok", Count: len(out)})
	return nil, ListLabelsOut{Labels: out}, nil
}

func (g *Guard) handleSearch(ctx context.Context, _ *mcp.CallToolRequest, in SearchIn) (*mcp.CallToolResult, SearchOut, error) {
	pol, err := g.policyFor(in.Account)
	if err != nil {
		return nil, SearchOut{}, err
	}
	if !g.limiter.Allow("gmail:"+in.Account+":search", pol.SearchRatePerMinute) {
		g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_search", Outcome: "rate_limited"})
		return nil, SearchOut{}, errors.New("search rate limit exceeded; try again shortly")
	}
	if IsBlockedSearchQueryWithPhrases(in.Query, pol.ExcludeLabel, pol.ExtraQuarantinePhrases) {
		g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_search", Outcome: "blocked", Reason: "blocked_query_terms"})
		return nil, SearchOut{Messages: []SearchHit{}}, nil
	}
	excludeID, err := g.resolveExcludeLabelID(ctx, in.Account, pol)
	if err != nil {
		if errors.Is(err, core.ErrDataProtectionPolicy) {
			g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_search", Outcome: "blocked", Reason: "data_protection_policy"})
			return nil, SearchOut{}, gmailApprovalRequiredErr(in.Account)
		}
		g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_search", Outcome: "error", Reason: "exclude_label_lookup_failed"})
		return nil, SearchOut{}, errors.New("unable to verify exclusion label policy")
	}

	limit := in.MaxResults
	if limit <= 0 || limit > pol.MaxSearchResults {
		limit = pol.MaxSearchResults
	}
	guardedQuery, qerr := buildGuardedSearchQuery(in.Query, pol.ExcludeLabel)
	if qerr != nil {
		return nil, SearchOut{}, qerr
	}
	raw, err := g.upstream.CallTool(ctx, in.Account, "search_threads", map[string]any{
		"query":    guardedQuery,
		"pageSize": limit,
	})
	if err != nil {
		if errors.Is(err, core.ErrDataProtectionPolicy) {
			g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_search", Outcome: "blocked", Reason: "data_protection_policy"})
			return nil, SearchOut{}, fmt.Errorf("Google Workspace MCP withheld results (DATA_PROTECTION_POLICY); run: gws-guard approve --account %s --service gmail", in.Account)
		}
		g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_search", Outcome: "error", Reason: "upstream_failed"})
		return nil, SearchOut{}, errors.New("upstream search failed")
	}

	threadIDs := extractThreadIDs(raw)
	if len(threadIDs) == 0 && hasDataProtectionOmission(raw) {
		g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_search", Outcome: "blocked", Reason: "data_protection_policy"})
		return nil, SearchOut{}, fmt.Errorf("Google Workspace MCP withheld results (DATA_PROTECTION_POLICY); run: gws-guard approve --account %s --service gmail", in.Account)
	}
	hits := make([]SearchHit, 0, len(threadIDs))
	blocked := 0
	for _, tid := range threadIDs {
		if len(hits) >= limit {
			break
		}
		tRaw, err := g.upstream.CallTool(ctx, in.Account, "get_thread", map[string]any{
			"threadId":      tid,
			"messageFormat": "FULL_CONTENT",
		})
		if err != nil {
			if errors.Is(err, core.ErrDataProtectionPolicy) {
				g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_search", Outcome: "blocked", Reason: "data_protection_policy"})
				return nil, SearchOut{}, gmailApprovalRequiredErr(in.Account)
			}
			continue
		}
		msgs, err := extractThreadMessages(tRaw, pol.AllowImageAttachments)
		if err != nil {
			continue
		}
		// Inspect every message in the thread; pick the latest non-quarantined message.
		var latestSafe *parsedMessage
		threadHasQuarantined := false
		for i := range msgs {
			qd := Classify(msgs[i].toInput(), pol, excludeID)
			if qd.Quarantined {
				threadHasQuarantined = true
				blocked++
				continue
			}
			mCopy := msgs[i]
			latestSafe = &mCopy
		}
		// If the thread is purely quarantined or mixed with sensitive auth content, hide from search.
		if latestSafe == nil || threadHasQuarantined {
			continue
		}
		hits = append(hits, SearchHit{
			MessageID: latestSafe.ID,
			ThreadID:  latestSafe.ThreadID,
			From:      core.SanitizeText(latestSafe.From),
			Date:      latestSafe.Date,
			Subject:   core.SanitizeText(latestSafe.Subject),
			Snippet:   core.SanitizeText(latestSafe.Snippet),
		})
	}
	g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_search", Outcome: "ok", Count: len(hits), Blocked: blocked})
	return nil, SearchOut{Messages: hits}, nil
}

func (g *Guard) handleGetMessage(ctx context.Context, _ *mcp.CallToolRequest, in GetMessageIn) (*mcp.CallToolResult, SanitizedMessage, error) {
	pol, err := g.policyFor(in.Account)
	if err != nil {
		return nil, SanitizedMessage{}, err
	}
	excludeID, err := g.resolveExcludeLabelID(ctx, in.Account, pol)
	if err != nil {
		return nil, SanitizedMessage{}, errors.New("unable to verify exclusion label policy")
	}
	raw, err := g.upstream.CallTool(ctx, in.Account, "get_message", map[string]any{
		"messageId":     in.MessageID,
		"messageFormat": "FULL_CONTENT",
	})
	if err != nil {
		if errors.Is(err, core.ErrDataProtectionPolicy) {
			g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_get_message", Outcome: "blocked", Reason: "data_protection_policy"})
			return nil, SanitizedMessage{}, gmailApprovalRequiredErr(in.Account)
		}
		return nil, SanitizedMessage{}, errors.New(errNotFound)
	}
	pm, ok := parseMessageMap(raw, pol.AllowImageAttachments)
	if !ok {
		g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_get_message", Outcome: "error", Reason: "malformed_upstream_message"})
		return nil, SanitizedMessage{}, errors.New(errNotFound)
	}
	qd := Classify(pm.toInput(), pol, excludeID)
	if qd.Quarantined {
		g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_get_message", Outcome: "quarantined", Reason: qd.Reason})
		return nil, SanitizedMessage{}, errors.New(errNotFound)
	}
	g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_get_message", Outcome: "ok"})
	return nil, pm.toSanitized(pol.AllowAttachments), nil
}

func (g *Guard) handleGetThread(ctx context.Context, _ *mcp.CallToolRequest, in GetThreadIn) (*mcp.CallToolResult, SanitizedThread, error) {
	pol, err := g.policyFor(in.Account)
	if err != nil {
		return nil, SanitizedThread{}, err
	}
	excludeID, err := g.resolveExcludeLabelID(ctx, in.Account, pol)
	if err != nil {
		return nil, SanitizedThread{}, errors.New("unable to verify exclusion label policy")
	}
	raw, err := g.upstream.CallTool(ctx, in.Account, "get_thread", map[string]any{
		"threadId":      in.ThreadID,
		"messageFormat": "FULL_CONTENT",
	})
	if err != nil {
		if errors.Is(err, core.ErrDataProtectionPolicy) {
			g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_get_thread", Outcome: "blocked", Reason: "data_protection_policy"})
			return nil, SanitizedThread{}, gmailApprovalRequiredErr(in.Account)
		}
		return nil, SanitizedThread{}, errors.New(errNotFound)
	}
	msgs, err := extractThreadMessages(raw, pol.AllowImageAttachments)
	if err != nil {
		g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_get_thread", Outcome: "error", Reason: "malformed_upstream_thread"})
		return nil, SanitizedThread{}, errors.New(errNotFound)
	}
	safe := make([]SanitizedMessage, 0, len(msgs))
	blocked := 0
	for _, pm := range msgs {
		qd := Classify(pm.toInput(), pol, excludeID)
		if qd.Quarantined {
			blocked++
			continue
		}
		safe = append(safe, pm.toSanitized(pol.AllowAttachments))
	}
	if len(safe) == 0 {
		g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_get_thread", Outcome: "quarantined", Blocked: blocked})
		return nil, SanitizedThread{}, errors.New(errNotFound)
	}
	g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_get_thread", Outcome: "ok", Count: len(safe), Blocked: blocked})
	return nil, SanitizedThread{ThreadID: in.ThreadID, Messages: safe}, nil
}

func (g *Guard) handleGetAttachment(ctx context.Context, _ *mcp.CallToolRequest, in GetAttachmentIn) (*mcp.CallToolResult, AttachmentContent, error) {
	pol, err := g.policyFor(in.Account)
	if err != nil {
		return nil, AttachmentContent{}, err
	}
	if !pol.AllowAttachments || g.attFetch == nil {
		return nil, AttachmentContent{}, errors.New("attachments are disabled for this account")
	}
	if !g.limiter.Allow("gmail:"+in.Account+":attachment", pol.SearchRatePerMinute) {
		g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_get_attachment", Outcome: "rate_limited"})
		return nil, AttachmentContent{}, errors.New("attachment rate limit exceeded; try again shortly")
	}
	excludeID, err := g.resolveExcludeLabelID(ctx, in.Account, pol)
	if err != nil {
		return nil, AttachmentContent{}, errors.New("unable to verify exclusion label policy")
	}
	// Fail-closed: re-fetch and re-classify parent message before touching attachment bytes.
	raw, err := g.upstream.CallTool(ctx, in.Account, "get_message", map[string]any{
		"messageId":     in.MessageID,
		"messageFormat": "FULL_CONTENT",
	})
	if err != nil {
		if errors.Is(err, core.ErrDataProtectionPolicy) {
			g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_get_attachment", Outcome: "blocked", Reason: "data_protection_policy"})
			return nil, AttachmentContent{}, gmailApprovalRequiredErr(in.Account)
		}
		return nil, AttachmentContent{}, errors.New(errNotFound)
	}
	pm, ok := parseMessageMap(raw, pol.AllowImageAttachments)
	if !ok {
		return nil, AttachmentContent{}, errors.New(errNotFound)
	}
	if qd := Classify(pm.toInput(), pol, excludeID); qd.Quarantined {
		g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_get_attachment", Outcome: "quarantined", Reason: qd.Reason})
		return nil, AttachmentContent{}, errors.New(errNotFound)
	}
	var meta *AttachmentMeta
	for i := range pm.Attachments {
		a := &pm.Attachments[i]
		if a.AttachmentID == in.AttachmentID || (a.UpstreamID != "" && a.UpstreamID == in.AttachmentID) || strings.EqualFold(a.Filename, in.AttachmentID) {
			meta = a
			break
		}
	}
	if meta == nil {
		return nil, AttachmentContent{}, errors.New(errNotFound)
	}
	if meta.Size > 0 && meta.Size > pol.MaxAttachmentBytes {
		return nil, AttachmentContent{}, fmt.Errorf("attachment exceeds size limit (%d bytes)", pol.MaxAttachmentBytes)
	}
	if _, ok := IsAllowedAttachment(meta.Filename, meta.MimeType, pol.AllowImageAttachments); !ok {
		g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_get_attachment", Outcome: "blocked", Reason: "disallowed_mime"})
		return nil, AttachmentContent{}, errors.New("attachment file type is not allowed")
	}

	release, err := AcquireExtractSlot(ctx)
	if err != nil {
		return nil, AttachmentContent{}, err
	}
	defer release()

	fetchID := meta.UpstreamID
	if fetchID == "" {
		fetchID = meta.AttachmentID
	}
	bytesData, err := g.attFetch.FetchAttachment(ctx, in.Account, in.MessageID, fetchID, pol.MaxAttachmentBytes)
	if err != nil {
		return nil, AttachmentContent{}, errors.New("failed to fetch attachment")
	}
	processed, qd, err := processAttachmentLocked(ctx, meta.Filename, meta.MimeType, bytesData, pol.AllowImageAttachments, pol.ExtraQuarantinePhrases...)
	if err != nil {
		return nil, AttachmentContent{}, err
	}
	if qd.Quarantined {
		g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_get_attachment", Outcome: "quarantined", Reason: "attachment_" + qd.Reason})
		return nil, AttachmentContent{}, errors.New(errNotFound)
	}
	g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_get_attachment", Outcome: "ok"})
	return nil, *processed, nil
}

func (g *Guard) handleCreateDraft(ctx context.Context, _ *mcp.CallToolRequest, in CreateDraftIn) (*mcp.CallToolResult, CreateDraftOut, error) {
	pol, err := g.policyFor(in.Account)
	if err != nil {
		return nil, CreateDraftOut{}, err
	}
	if !pol.AllowDrafts {
		return nil, CreateDraftOut{}, errors.New("draft creation is disabled for this account")
	}
	if !g.limiter.Allow("gmail:"+in.Account+":draft", pol.DraftRatePerMinute) {
		g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_create_draft", Outcome: "rate_limited"})
		return nil, CreateDraftOut{}, errors.New("draft rate limit exceeded")
	}
	subject, body, verr := ValidateDraftContent(in.Subject, in.Body)
	if verr != nil {
		if strings.Contains(verr.Error(), "sensitive") {
			g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_create_draft", Outcome: "blocked", Reason: "sensitive_draft_content"})
		}
		return nil, CreateDraftOut{}, verr
	}
	if matchesExtraPhrases(subject+"\n"+body, pol.ExtraQuarantinePhrases) {
		g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_create_draft", Outcome: "blocked", Reason: "sensitive_draft_content"})
		return nil, CreateDraftOut{}, errors.New("refusing to create draft containing sensitive/auth content")
	}

	args := map[string]any{
		"subject": subject,
		"body":    body,
	}
	notice := "Draft saved with no recipients; add recipients and send manually in Gmail."
	if in.ReplyToMessageID != "" {
		excludeID, err := g.resolveExcludeLabelID(ctx, in.Account, pol)
		if err != nil {
			if errors.Is(err, core.ErrDataProtectionPolicy) {
				return nil, CreateDraftOut{}, gmailApprovalRequiredErr(in.Account)
			}
			return nil, CreateDraftOut{}, errors.New("unable to verify exclusion label policy")
		}
		raw, err := g.upstream.CallTool(ctx, in.Account, "get_message", map[string]any{
			"messageId":     in.ReplyToMessageID,
			"messageFormat": "FULL_CONTENT",
		})
		if err != nil {
			if errors.Is(err, core.ErrDataProtectionPolicy) {
				return nil, CreateDraftOut{}, gmailApprovalRequiredErr(in.Account)
			}
			return nil, CreateDraftOut{}, errors.New(errNotFound)
		}
		pm, ok := parseMessageMap(raw, pol.AllowImageAttachments)
		if !ok {
			return nil, CreateDraftOut{}, errors.New(errNotFound)
		}
		if qd := Classify(pm.toInput(), pol, excludeID); qd.Quarantined {
			return nil, CreateDraftOut{}, errors.New(errNotFound)
		}
		parsedAddr, parseErr := mail.ParseAddress(strings.TrimSpace(pm.From))
		if parseErr != nil || parsedAddr.Address == "" {
			return nil, CreateDraftOut{}, errors.New("unable to derive valid reply recipient")
		}
		args["to"] = []string{strings.ToLower(strings.TrimSpace(parsedAddr.Address))}
		args["replyToMessageId"] = in.ReplyToMessageID
		notice = "Reply draft saved with server-derived recipient from the original thread; review and send manually in Gmail."
	}

	res, err := g.upstream.CallTool(ctx, in.Account, "create_draft", args)
	if err != nil {
		if errors.Is(err, core.ErrDataProtectionPolicy) {
			g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_create_draft", Outcome: "blocked", Reason: "data_protection_policy"})
			return nil, CreateDraftOut{}, gmailApprovalRequiredErr(in.Account)
		}
		g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_create_draft", Outcome: "error"})
		return nil, CreateDraftOut{}, errors.New("upstream draft creation failed")
	}
	draftID := strField(res, "id", "draftId")
	if draftID == "" {
		g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_create_draft", Outcome: "error", Reason: "missing_draft_id"})
		return nil, CreateDraftOut{}, errors.New("upstream did not return a draft ID")
	}
	g.audit.Log(core.AuditEvent{Service: "gmail", Account: in.Account, Tool: "gmail_create_draft", Outcome: "ok"})
	return nil, CreateDraftOut{DraftID: draftID, Notice: notice}, nil
}

// --- Helpers ---

func (g *Guard) policyFor(account string) (*core.GmailPolicy, error) {
	p, ok := g.accounts[account]
	if !ok {
		return nil, fmt.Errorf("unknown or disabled Gmail account %q", account)
	}
	return p, nil
}

func (g *Guard) resolveExcludeLabelID(ctx context.Context, account string, pol *core.GmailPolicy) (string, error) {
	now := time.Now()
	g.labelMu.Lock()
	if c, ok := g.excludeLabelID[account]; ok && now.Before(c.expiresAt) {
		g.labelMu.Unlock()
		return c.id, nil
	}
	g.labelMu.Unlock()

	raw, err := g.upstream.CallTool(ctx, account, "list_labels", map[string]any{})
	if err != nil {
		return "", err
	}
	labels, err := parseLabels(raw)
	if err != nil {
		return "", err
	}
	for _, l := range labels {
		if strings.EqualFold(l.Name, pol.ExcludeLabel) {
			if l.ID == "" {
				return "", errors.New("malformed exclude label: missing id")
			}
			g.labelMu.Lock()
			g.excludeLabelID[account] = cachedLabel{id: l.ID, expiresAt: now.Add(labelCacheTTL)}
			g.labelMu.Unlock()
			return l.ID, nil
		}
	}
	// Label does not exist yet: do not cache indefinitely so newly created No-LLM labels take effect promptly.
	return "", nil
}

type parsedMessage struct {
	ID          string
	ThreadID    string
	From        string
	To          string
	Date        string
	Subject     string
	Snippet     string
	PlainBody   string
	HTMLBody    string
	LabelIDs    []string
	Attachments []AttachmentMeta
}

func (pm parsedMessage) toInput() MessageInput {
	var attNames []string
	if len(pm.Attachments) > 0 {
		attNames = make([]string, 0, len(pm.Attachments))
		for _, a := range pm.Attachments {
			if a.Filename != "" {
				attNames = append(attNames, a.Filename)
			}
		}
	}
	return MessageInput{
		ID:              pm.ID,
		ThreadID:        pm.ThreadID,
		From:            pm.From,
		Subject:         pm.Subject,
		Snippet:         pm.Snippet,
		PlainBody:       pm.PlainBody,
		HTMLBody:        pm.HTMLBody,
		LabelIDs:        pm.LabelIDs,
		AttachmentNames: attNames,
	}
}

func (pm parsedMessage) toSanitized(includeAttachments bool) SanitizedMessage {
	body := pm.PlainBody
	if strings.TrimSpace(body) == "" && pm.HTMLBody != "" {
		body, _ = core.HTMLToPlainText(pm.HTMLBody)
	}
	sm := SanitizedMessage{
		MessageID: pm.ID,
		ThreadID:  pm.ThreadID,
		From:      core.SanitizeText(pm.From),
		To:        core.SanitizeText(pm.To),
		Date:      pm.Date,
		Subject:   core.SanitizeText(pm.Subject),
		Body:      core.SanitizeText(body),
	}
	if includeAttachments && len(pm.Attachments) > 0 {
		sm.Attachments = pm.Attachments
	}
	return sm
}

func strField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

func parseLabels(raw map[string]any) ([]LabelInfo, error) {
	v, has := raw["labels"]
	if !has {
		return nil, errors.New("malformed list_labels response: missing labels")
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("malformed list_labels response: labels is not a list")
	}
	out := make([]LabelInfo, 0, len(arr))
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, errors.New("malformed list_labels response: label entry is not an object")
		}
		id := strField(m, "id", "labelId")
		name := strField(m, "name")
		if id == "" || name == "" {
			return nil, errors.New("malformed list_labels response: label missing id or name")
		}
		out = append(out, LabelInfo{
			ID:   id,
			Name: name,
		})
	}
	return out, nil
}

// ValidateDraftContent sanitizes and validates plain-text draft subject & body.
// Shared between live draft creation and CLI --preview so previews never diverge.
func ValidateDraftContent(rawSubject, rawBody string) (subject, body string, err error) {
	subject = strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(core.StripInvisibleUnicode(rawSubject)))
	body = strings.TrimSpace(core.StripInvisibleUnicode(rawBody))
	if subject == "" || body == "" {
		return "", "", errors.New("subject and body are required")
	}
	combined := subject + "\n" + body
	if strings.Contains(combined, "[REDACTED:") ||
		ClassifyText(combined).Quarantined ||
		hasAuthURLInText(combined) ||
		core.MaskSecrets(combined) != combined {
		return "", "", errors.New("refusing to create draft containing sensitive/auth content")
	}
	return subject, body, nil
}

func buildGuardedSearchQuery(userQuery, excludeLabel string) (string, error) {
	q := strings.TrimSpace(core.StripInvisibleUnicode(userQuery))
	depth := 0
	for _, r := range q {
		if r == '(' {
			depth++
		} else if r == ')' {
			depth--
			if depth < 0 {
				return "", errors.New("invalid search query: unbalanced parentheses")
			}
		}
	}
	if depth != 0 {
		return "", errors.New("invalid search query: unbalanced parentheses")
	}
	lbl := strings.TrimSpace(excludeLabel)
	if strings.ContainsAny(lbl, " \t\"") {
		lbl = `"` + strings.ReplaceAll(lbl, `"`, "") + `"`
	}
	if q == "" {
		return fmt.Sprintf("-label:%s -in:drafts", lbl), nil
	}
	return fmt.Sprintf("(%s) -label:%s -in:drafts", q, lbl), nil
}

func extractThreadIDs(raw map[string]any) []string {
	arr, _ := raw["threads"].([]any)
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if id := strField(m, "id", "threadId"); id != "" {
			out = append(out, id)
		}
	}
	return out
}

func gmailApprovalRequiredErr(account string) error {
	return fmt.Errorf("Google Workspace MCP withheld results (DATA_PROTECTION_POLICY); run: gws-guard approve --account %s --service gmail", account)
}

func hasDataProtectionOmission(raw map[string]any) bool {
	oc, ok := raw["omittedContent"].(map[string]any)
	if !ok {
		return false
	}
	counts, _ := oc["omittedReasonCounts"].([]any)
	for _, item := range counts {
		m, _ := item.(map[string]any)
		if r, _ := m["reason"].(string); strings.EqualFold(r, "DATA_PROTECTION_POLICY") {
			return true
		}
	}
	return false
}

func extractThreadMessages(raw map[string]any, allowImages bool) ([]parsedMessage, error) {
	v, has := raw["messages"]
	if !has {
		return nil, errors.New("malformed thread response: missing messages")
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("malformed thread response: messages is not a list")
	}
	out := make([]parsedMessage, 0, len(arr))
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, errors.New("malformed thread response: message entry is not an object")
		}
		pm, valid := parseMessageMap(m, allowImages)
		if !valid {
			return nil, errors.New("malformed thread response: invalid message payload")
		}
		out = append(out, pm)
	}
	return out, nil
}

func parseMessageMap(m map[string]any, allowImages bool) (parsedMessage, bool) {
	id := strField(m, "id", "messageId")
	if id == "" {
		return parsedMessage{}, false
	}
	to := strField(m, "to")
	if to == "" {
		if arr, ok := m["toRecipients"].([]any); ok {
			parts := make([]string, 0, len(arr))
			for _, v := range arr {
				if s, ok := v.(string); ok && s != "" {
					parts = append(parts, s)
				}
			}
			to = strings.Join(parts, ", ")
		}
	}
	pm := parsedMessage{
		ID:        id,
		ThreadID:  strField(m, "threadId", "thread_id"),
		From:      strField(m, "from", "sender"),
		To:        to,
		Date:      strField(m, "date", "internalDate"),
		Subject:   strField(m, "subject"),
		Snippet:   strField(m, "snippet"),
		PlainBody: strField(m, "plaintextBody", "textBody", "plainBody", "body", "text"),
		HTMLBody:  strField(m, "htmlBody", "html"),
	}
	if rawLids, hasLids := m["labelIds"]; hasLids && rawLids != nil {
		lids, ok := rawLids.([]any)
		if !ok {
			return parsedMessage{}, false
		}
		for _, v := range lids {
			s, ok := v.(string)
			if !ok {
				return parsedMessage{}, false
			}
			pm.LabelIDs = append(pm.LabelIDs, s)
		}
	}
	if atts, ok := m["attachments"].([]any); ok {
		for _, a := range atts {
			am, ok := a.(map[string]any)
			if !ok {
				continue
			}
			fn := strField(am, "filename", "name")
			mt := strField(am, "mimeType", "mime_type")
			_, allowed := IsAllowedAttachment(fn, mt, allowImages)
			var sz int64
			if f, ok := am["size"].(float64); ok {
				sz = int64(f)
			}
			rawAttID := strField(am, "attachmentId", "id")
			publicID := rawAttID
			// Gmail rotates 400+ char ephemeral attachmentIds on every get_message call;
			// expose a compact deterministic handle (att_1, att_2, ...) and resolve to the fresh UpstreamID on fetch.
			if len(rawAttID) > 64 {
				publicID = fmt.Sprintf("att_%d", len(pm.Attachments)+1)
			}
			pm.Attachments = append(pm.Attachments, AttachmentMeta{
				AttachmentID: publicID,
				UpstreamID:   rawAttID,
				Filename:     core.StripInvisibleUnicode(fn),
				MimeType:     mt,
				Size:         sz,
				Allowed:      allowed,
			})
		}
	}
	return pm, true
}
