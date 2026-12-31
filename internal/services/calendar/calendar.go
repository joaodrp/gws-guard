package calendar

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/joaodrp/gws-guard/internal/core"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	ScopeCalendarReadonly    = "https://www.googleapis.com/auth/calendar.readonly"
	ScopeCalendarEventsOwned = "https://www.googleapis.com/auth/calendar.events.owned"

	errNotFound = "calendar or event not found"
	calCacheTTL = 5 * time.Minute
)

// RequiredScopes returns minimal OAuth scopes for a Calendar policy.
// Calendar is strictly read-only because Google's Calendar MCP create_event
// currently requires scopes that also permit event deletion.
func RequiredScopes(_ *core.CalendarPolicy) []string {
	return []string{ScopeCalendarReadonly}
}

type cachedAllowedCals struct {
	ids       map[string]bool
	primaryID string
	list      []CalendarInfo
	expiresAt time.Time
}

// Guard implements core.ServiceGuard for Google Calendar.
type Guard struct {
	accounts map[string]*core.CalendarPolicy
	upstream core.UpstreamCaller
	audit    *core.AuditLogger
	limiter  *core.RateLimiter

	mu      sync.Mutex
	allowed map[string]cachedAllowedCals
}

func NewGuard(cfg *core.Config, upstream core.UpstreamCaller, audit *core.AuditLogger, limiter *core.RateLimiter) *Guard {
	accs := make(map[string]*core.CalendarPolicy)
	for name, acc := range cfg.Accounts {
		if acc != nil && acc.Calendar != nil && acc.Calendar.Enabled {
			accs[name] = acc.Calendar
		}
	}
	return &Guard{
		accounts: accs,
		upstream: upstream,
		audit:    audit,
		limiter:  limiter,
		allowed:  make(map[string]cachedAllowedCals),
	}
}

func (g *Guard) Name() string { return "calendar" }

func (g *Guard) RegisterTools(s *mcp.Server) {
	if len(g.accounts) == 0 {
		return
	}
	mcp.AddTool(s, &mcp.Tool{
		Name:        "calendar_list_accounts",
		Description: "List configured Google Calendar accounts and their allowed capabilities.",
	}, g.handleListAccounts)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "calendar_list_calendars",
		Description: "List accessible Google Calendars (excluding private/blocked calendars).",
	}, g.handleListCalendars)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "calendar_list_events",
		Description: "List sanitized events in a time range for an allowed calendar.",
	}, g.handleListEvents)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "calendar_get_event",
		Description: "Get a single sanitized calendar event by ID.",
	}, g.handleGetEvent)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "calendar_suggest_time",
		Description: "Suggest free meeting times (disabled when calendar exclusions are configured).",
	}, g.handleSuggestTime)
}

// --- Input / Output types ---

type AccountSummary struct {
	Account     string `json:"account"`
	AllowWrites bool   `json:"allow_writes"`
}

type ListAccountsOut struct {
	Accounts []AccountSummary `json:"accounts"`
}

type AccountIn struct {
	Account string `json:"account" jsonschema:"Configured account name"`
}

type CalendarInfo struct {
	ID       string `json:"id"`
	Summary  string `json:"summary"`
	TimeZone string `json:"time_zone,omitempty"`
}

type ListCalendarsOut struct {
	Calendars []CalendarInfo `json:"calendars"`
}

type ListEventsIn struct {
	Account    string `json:"account" jsonschema:"Configured account name"`
	CalendarID string `json:"calendar_id,omitempty" jsonschema:"Calendar ID (default: primary)"`
	TimeMin    string `json:"time_min,omitempty" jsonschema:"RFC3339 lower bound (startTime)"`
	TimeMax    string `json:"time_max,omitempty" jsonschema:"RFC3339 upper bound (endTime)"`
	MaxResults int    `json:"max_results,omitempty" jsonschema:"Maximum events to return (pageSize)"`
}

type SanitizedEvent struct {
	ID          string `json:"id"`
	Summary     string `json:"summary"`
	Description string `json:"description,omitempty"`
	Location    string `json:"location,omitempty"`
	Start       string `json:"start"`
	End         string `json:"end"`
	Status      string `json:"status,omitempty"`
}

type ListEventsOut struct {
	Events []SanitizedEvent `json:"events"`
}

type GetEventIn struct {
	Account    string `json:"account" jsonschema:"Configured account name"`
	CalendarID string `json:"calendar_id,omitempty" jsonschema:"Calendar ID (default: primary)"`
	EventID    string `json:"event_id" jsonschema:"Event ID"`
}

type SuggestTimeIn struct {
	Account         string   `json:"account" jsonschema:"Configured account name"`
	AttendeeEmails  []string `json:"attendee_emails" jsonschema:"Attendee email addresses to check availability for"`
	TimeMin         string   `json:"time_min" jsonschema:"RFC3339 range start (startTime)"`
	TimeMax         string   `json:"time_max" jsonschema:"RFC3339 range end (endTime)"`
	DurationMinutes int      `json:"duration_minutes" jsonschema:"Desired slot duration in minutes"`
}

type SuggestTimeOut struct {
	TimeSlots        []map[string]any `json:"time_slots"`
	OmittedAttendees []string         `json:"omitted_attendees,omitempty"`
}

type CreateEventIn struct {
	Account     string `json:"account" jsonschema:"Configured account name"`
	CalendarID  string `json:"calendar_id,omitempty" jsonschema:"Calendar ID (default: primary)"`
	Summary     string `json:"summary" jsonschema:"Event title"`
	Description string `json:"description,omitempty" jsonschema:"Plain-text event notes"`
	Start       string `json:"start" jsonschema:"RFC3339 startTime"`
	End         string `json:"end" jsonschema:"RFC3339 endTime"`
}

type CreateEventOut struct {
	EventID string `json:"event_id"`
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
		// Report effective write capability (always false until Google adds a non-deleting Calendar scope).
		out.Accounts = append(out.Accounts, AccountSummary{Account: n, AllowWrites: false})
	}
	return nil, out, nil
}

func (g *Guard) handleListCalendars(ctx context.Context, _ *mcp.CallToolRequest, in AccountIn) (*mcp.CallToolResult, ListCalendarsOut, error) {
	pol, err := g.policyFor(in.Account)
	if err != nil {
		return nil, ListCalendarsOut{}, err
	}
	if !g.limiter.Allow("calendar:"+in.Account+":read", 60) {
		g.audit.Log(core.AuditEvent{Service: "calendar", Account: in.Account, Tool: "calendar_list_calendars", Outcome: "rate_limited"})
		return nil, ListCalendarsOut{}, errors.New("calendar rate limit exceeded; try again shortly")
	}
	cals, err := g.resolveAllowedCalendars(ctx, in.Account, pol)
	if err != nil {
		if isApprovalRequiredErr(err) {
			g.audit.Log(core.AuditEvent{Service: "calendar", Account: in.Account, Tool: "calendar_list_calendars", Outcome: "blocked", Reason: "data_protection_policy"})
			return nil, ListCalendarsOut{}, err
		}
		return nil, ListCalendarsOut{}, errors.New("upstream list_calendars failed")
	}
	g.audit.Log(core.AuditEvent{Service: "calendar", Account: in.Account, Tool: "calendar_list_calendars", Outcome: "ok", Count: len(cals.list)})
	return nil, ListCalendarsOut{Calendars: cals.list}, nil
}

func (g *Guard) handleListEvents(ctx context.Context, _ *mcp.CallToolRequest, in ListEventsIn) (*mcp.CallToolResult, ListEventsOut, error) {
	pol, err := g.policyFor(in.Account)
	if err != nil {
		return nil, ListEventsOut{}, err
	}
	if !g.limiter.Allow("calendar:"+in.Account+":read", 60) {
		g.audit.Log(core.AuditEvent{Service: "calendar", Account: in.Account, Tool: "calendar_list_events", Outcome: "rate_limited"})
		return nil, ListEventsOut{}, errors.New("calendar rate limit exceeded; try again shortly")
	}
	calID, err := g.resolveAndCheckCalendar(ctx, in.Account, pol, in.CalendarID)
	if err != nil {
		if isApprovalRequiredErr(err) {
			g.audit.Log(core.AuditEvent{Service: "calendar", Account: in.Account, Tool: "calendar_list_events", Outcome: "blocked", Reason: "data_protection_policy"})
			return nil, ListEventsOut{}, err
		}
		g.audit.Log(core.AuditEvent{Service: "calendar", Account: in.Account, Tool: "calendar_list_events", Outcome: "blocked", Reason: "excluded_calendar"})
		return nil, ListEventsOut{}, errors.New(errNotFound)
	}
	limit := in.MaxResults
	if limit <= 0 || limit > pol.MaxEvents {
		limit = pol.MaxEvents
	}
	// Official calendarmcp list_events contract: calendarId, pageSize, startTime, endTime.
	args := map[string]any{
		"calendarId": calID,
		"pageSize":   limit,
	}
	if in.TimeMin != "" {
		args["startTime"] = in.TimeMin
	}
	if in.TimeMax != "" {
		args["endTime"] = in.TimeMax
	}
	raw, err := g.upstream.CallTool(ctx, in.Account, "list_events", args)
	if err != nil {
		if isDataProtectionErr(err) {
			g.audit.Log(core.AuditEvent{Service: "calendar", Account: in.Account, Tool: "calendar_list_events", Outcome: "blocked", Reason: "data_protection_policy"})
			return nil, ListEventsOut{}, approvalRequiredErr(in.Account)
		}
		return nil, ListEventsOut{}, errors.New("upstream list_events failed")
	}
	arr, _ := raw["events"].([]any)
	if arr == nil {
		arr, _ = raw["items"].([]any)
	}
	events := make([]SanitizedEvent, 0, len(arr))
	for _, item := range arr {
		if m, ok := item.(map[string]any); ok {
			events = append(events, sanitizeEvent(m))
		}
	}
	g.audit.Log(core.AuditEvent{Service: "calendar", Account: in.Account, Tool: "calendar_list_events", Outcome: "ok", Count: len(events)})
	return nil, ListEventsOut{Events: events}, nil
}

func (g *Guard) handleGetEvent(ctx context.Context, _ *mcp.CallToolRequest, in GetEventIn) (*mcp.CallToolResult, SanitizedEvent, error) {
	pol, err := g.policyFor(in.Account)
	if err != nil {
		return nil, SanitizedEvent{}, err
	}
	calID, err := g.resolveAndCheckCalendar(ctx, in.Account, pol, in.CalendarID)
	if err != nil {
		if isApprovalRequiredErr(err) {
			g.audit.Log(core.AuditEvent{Service: "calendar", Account: in.Account, Tool: "calendar_get_event", Outcome: "blocked", Reason: "data_protection_policy"})
			return nil, SanitizedEvent{}, err
		}
		return nil, SanitizedEvent{}, errors.New(errNotFound)
	}
	raw, err := g.upstream.CallTool(ctx, in.Account, "get_event", map[string]any{
		"calendarId": calID,
		"eventId":    in.EventID,
	})
	if err != nil {
		if isDataProtectionErr(err) {
			g.audit.Log(core.AuditEvent{Service: "calendar", Account: in.Account, Tool: "calendar_get_event", Outcome: "blocked", Reason: "data_protection_policy"})
			return nil, SanitizedEvent{}, approvalRequiredErr(in.Account)
		}
		return nil, SanitizedEvent{}, errors.New(errNotFound)
	}
	g.audit.Log(core.AuditEvent{Service: "calendar", Account: in.Account, Tool: "calendar_get_event", Outcome: "ok"})
	return nil, sanitizeEvent(raw), nil
}

func (g *Guard) handleSuggestTime(ctx context.Context, _ *mcp.CallToolRequest, in SuggestTimeIn) (*mcp.CallToolResult, SuggestTimeOut, error) {
	pol, err := g.policyFor(in.Account)
	if err != nil {
		return nil, SuggestTimeOut{}, err
	}
	// H5: Disable suggest_time when exclude_calendars is configured because upstream
	// cannot guarantee excluded calendars are omitted from availability calculations.
	if len(pol.ExcludeCalendars) > 0 {
		g.audit.Log(core.AuditEvent{Service: "calendar", Account: in.Account, Tool: "calendar_suggest_time", Outcome: "blocked", Reason: "exclusions_configured"})
		return nil, SuggestTimeOut{}, errors.New("suggest_time is disabled while exclude_calendars is configured")
	}
	if len(in.AttendeeEmails) == 0 {
		return nil, SuggestTimeOut{}, errors.New("attendee_emails is required")
	}
	raw, err := g.upstream.CallTool(ctx, in.Account, "suggest_time", map[string]any{
		"attendeeEmails":  in.AttendeeEmails,
		"startTime":       in.TimeMin,
		"endTime":         in.TimeMax,
		"durationMinutes": in.DurationMinutes,
	})
	if err != nil {
		if isDataProtectionErr(err) {
			g.audit.Log(core.AuditEvent{Service: "calendar", Account: in.Account, Tool: "calendar_suggest_time", Outcome: "blocked", Reason: "data_protection_policy"})
			return nil, SuggestTimeOut{}, approvalRequiredErr(in.Account)
		}
		return nil, SuggestTimeOut{}, errors.New("upstream suggest_time failed")
	}
	arr, _ := raw["timeSlots"].([]any)
	if arr == nil {
		arr, _ = raw["slots"].([]any)
	}
	slots := make([]map[string]any, 0, len(arr))
	for _, s := range arr {
		if m, ok := s.(map[string]any); ok {
			slots = append(slots, sanitizeSlotMap(m))
		}
	}
	var omitted []string
	if oa, ok := raw["omittedAttendees"].([]any); ok {
		for _, item := range oa {
			if s, ok := item.(string); ok && s != "" {
				omitted = append(omitted, core.SanitizeText(s))
			} else if m, ok := item.(map[string]any); ok {
				if e := strField(m, "email", "id", "reason"); e != "" {
					omitted = append(omitted, core.SanitizeText(e))
				}
			}
		}
	}
	g.audit.Log(core.AuditEvent{Service: "calendar", Account: in.Account, Tool: "calendar_suggest_time", Outcome: "ok", Count: len(slots)})
	return nil, SuggestTimeOut{TimeSlots: slots, OmittedAttendees: omitted}, nil
}

func sanitizeSlotMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		switch tv := v.(type) {
		case string:
			out[k] = core.SanitizeText(tv)
		case map[string]any:
			out[k] = sanitizeSlotMap(tv)
		default:
			out[k] = v
		}
	}
	return out
}

func (g *Guard) handleCreateEvent(_ context.Context, _ *mcp.CallToolRequest, _ CreateEventIn) (*mcp.CallToolResult, CreateEventOut, error) {
	return nil, CreateEventOut{}, errors.New("calendar writes are disabled: Google Calendar MCP create_event requires scopes that permit deletion")
}

// --- Helpers ---

func (g *Guard) policyFor(account string) (*core.CalendarPolicy, error) {
	p, ok := g.accounts[account]
	if !ok {
		return nil, fmt.Errorf("unknown or disabled Calendar account %q", account)
	}
	return p, nil
}

// resolveAllowedCalendars fetches all pages of list_calendars and computes the
// canonical set of permitted calendar IDs (H5).
func (g *Guard) resolveAllowedCalendars(ctx context.Context, account string, pol *core.CalendarPolicy) (cachedAllowedCals, error) {
	now := time.Now()
	g.mu.Lock()
	if c, ok := g.allowed[account]; ok && now.Before(c.expiresAt) {
		g.mu.Unlock()
		return c, nil
	}
	g.mu.Unlock()

	ids := make(map[string]bool)
	primaryID := ""
	list := make([]CalendarInfo, 0)
	var personalCands []CalendarInfo
	excludedPersonal := false
	pageToken := ""
	for page := 0; page < 10; page++ {
		args := map[string]any{}
		if pageToken != "" {
			args["pageToken"] = pageToken
		}
		raw, err := g.upstream.CallTool(ctx, account, "list_calendars", args)
		if err != nil {
			if isDataProtectionErr(err) {
				// Google Calendar MCP fails all of list_calendars when any subscribed/shared
				// external calendar triggers DLP/grounding policies. Only fall back to
				// primary when no exclude_calendars policy is configured; stay fail-closed
				// whenever any exclusion exists so IDs or transformed summaries cannot be bypassed.
				if page == 0 && len(pol.ExcludeCalendars) == 0 {
					pRaw, perr := g.upstream.CallTool(ctx, account, "list_events", map[string]any{"calendarId": "primary", "pageSize": 1})
					if perr == nil && isValidPrimaryEventsProbe(pRaw) {
						summary := core.SanitizeText(strField(pRaw, "summary"))
						if summary == "" {
							summary = "primary"
						}
						entry := cachedAllowedCals{
							ids:       map[string]bool{"primary": true},
							primaryID: "primary",
							list: []CalendarInfo{{
								ID:       "primary",
								Summary:  summary,
								TimeZone: strField(pRaw, "timeZone"),
							}},
							expiresAt: now.Add(calCacheTTL),
						}
						g.mu.Lock()
						g.allowed[account] = entry
						g.mu.Unlock()
						return entry, nil
					}
				}
				return cachedAllowedCals{}, approvalRequiredErr(account)
			}
			return cachedAllowedCals{}, err
		}
		arr, ok := raw["calendars"].([]any)
		if !ok {
			arr, ok = raw["items"].([]any)
		}
		if !ok {
			return cachedAllowedCals{}, errors.New("malformed list_calendars response: missing calendars array")
		}
		for _, item := range arr {
			m, ok := item.(map[string]any)
			if !ok {
				return cachedAllowedCals{}, errors.New("malformed list_calendars response: calendar entry is not an object")
			}
			id := strField(m, "id", "calendarId")
			summary := strField(m, "summary")
			if id == "" || (len(pol.ExcludeCalendars) > 0 && summary == "") {
				return cachedAllowedCals{}, errors.New("malformed list_calendars response: calendar missing id or summary")
			}
			lowID := strings.ToLower(id)
			isPersonalLike := strings.Contains(lowID, "@") &&
				!strings.Contains(lowID, "@group.") &&
				!strings.Contains(lowID, "@import.") &&
				!strings.Contains(lowID, "@resource.")
			if isExcludedCalendar(id, summary, pol.ExcludeCalendars) {
				if isPersonalLike {
					excludedPersonal = true
				}
				continue
			}
			if isPrimary, _ := m["primary"].(bool); isPrimary || id == "primary" {
				primaryID = id
			}
			info := CalendarInfo{
				ID:       id,
				Summary:  core.SanitizeText(summary),
				TimeZone: strField(m, "timeZone"),
			}
			ids[id] = true
			list = append(list, info)
			if isPersonalLike {
				personalCands = append(personalCands, info)
			}
		}
		next := strField(raw, "nextPageToken")
		if next == "" {
			break
		}
		pageToken = next
	}
	// Google's calendarmcp /mcp/v1self list_calendars omits "primary": true.
	// Resolve primaryID safely against the already-filtered allowed calendar list.
	// Never alias primary to a remaining personal calendar if another personal calendar was excluded!
	if primaryID == "" && !excludedPersonal && !isExcludedCalendar("primary", "primary", pol.ExcludeCalendars) {
		switch len(personalCands) {
		case 1:
			primaryID = personalCands[0].ID
		default:
			if len(personalCands) > 1 && len(pol.ExcludeCalendars) == 0 {
				if pRaw, perr := g.upstream.CallTool(ctx, account, "list_events", map[string]any{"calendarId": "primary", "pageSize": 1}); perr == nil {
					pSummary := core.SanitizeText(strField(pRaw, "summary"))
					for _, c := range personalCands {
						if pSummary != "" && strings.EqualFold(c.Summary, pSummary) {
							primaryID = c.ID
							break
						}
					}
				}
			}
		}
	}
	entry := cachedAllowedCals{ids: ids, primaryID: primaryID, list: list, expiresAt: now.Add(calCacheTTL)}
	g.mu.Lock()
	g.allowed[account] = entry
	g.mu.Unlock()
	return entry, nil
}

func (g *Guard) resolveAndCheckCalendar(ctx context.Context, account string, pol *core.CalendarPolicy, calID string) (string, error) {
	if calID == "" {
		calID = "primary"
	}
	if isExcludedCalendar(calID, calID, pol.ExcludeCalendars) {
		return "", errors.New(errNotFound)
	}
	cals, err := g.resolveAllowedCalendars(ctx, account, pol)
	if err != nil {
		if isApprovalRequiredErr(err) {
			return "", err
		}
		return "", errors.New(errNotFound)
	}
	if calID == "primary" && cals.primaryID != "" {
		calID = cals.primaryID
	}
	if !cals.ids[calID] {
		return "", errors.New(errNotFound)
	}
	return calID, nil
}

func isExcludedCalendar(id, summary string, excluded []string) bool {
	for _, ex := range excluded {
		ex = strings.TrimSpace(ex)
		if ex == "" {
			continue
		}
		if strings.EqualFold(id, ex) || strings.EqualFold(summary, ex) {
			return true
		}
	}
	return false
}

func isValidPrimaryEventsProbe(raw map[string]any) bool {
	if raw == nil {
		return false
	}
	if strField(raw, "summary") != "" || strField(raw, "timeZone") != "" {
		return true
	}
	if _, ok := raw["events"].([]any); ok {
		return true
	}
	if _, ok := raw["items"].([]any); ok {
		return true
	}
	return false
}

func isDataProtectionErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, core.ErrDataProtectionPolicy) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "dlp") ||
		strings.Contains(low, "grounding policies") ||
		strings.Contains(low, "data_protection_policy") ||
		strings.Contains(low, "missingrequiredclientcapability")
}

func approvalRequiredErr(account string) error {
	return fmt.Errorf("Google Workspace MCP blocked Calendar access (DLP/approval required); run: gws-guard approve --account %s --service calendar", account)
}

func isApprovalRequiredErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "gws-guard approve --account ")
}

func sanitizeEvent(m map[string]any) SanitizedEvent {
	desc := strField(m, "description")
	if strings.Contains(desc, "<") && strings.Contains(desc, ">") {
		desc, _ = core.HTMLToPlainText(desc)
	}
	return SanitizedEvent{
		ID:          strField(m, "id", "eventId"),
		Summary:     core.SanitizeText(strField(m, "summary")),
		Description: core.SanitizeText(desc),
		Location:    core.SanitizeText(strField(m, "location")),
		Start:       extractTime(m["start"]),
		End:         extractTime(m["end"]),
		Status:      strField(m, "status"),
	}
}

func extractTime(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if m, ok := v.(map[string]any); ok {
		return strField(m, "dateTime", "date")
	}
	return ""
}

func strField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}
