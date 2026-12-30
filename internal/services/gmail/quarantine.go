package gmail

import (
	"net/mail"
	"net/url"
	"regexp"
	"strings"

	"github.com/joaodrp/gws-guard/internal/core"
)

// MessageInput is the normalized, decoded email passed into the quarantine classifier.
type MessageInput struct {
	ID        string
	ThreadID  string
	From      string
	Subject   string
	Snippet   string
	PlainBody string
	HTMLBody  string
	LabelIDs  []string
	Headers   map[string]string
}

// QuarantineDecision is the deterministic result of evaluating a message.
type QuarantineDecision struct {
	Quarantined bool
	Reason      string // owner-only diagnostic; NEVER returned to the LLM
}

var defaultSensitiveDomains = map[string]bool{
	"accounts.google.com":   true,
	"appleid.apple.com":     true,
	"id.apple.com":          true,
	"account.microsoft.com": true,
	"1password.com":         true,
	"bitwarden.com":         true,
	"auth0.com":             true,
	"okta.com":              true,
	"duo.com":               true,
	"login.gov":             true,
}

var defaultSensitiveLocalParts = []string{
	"security@",
	"account-security@",
	"accounts-noreply@",
	"auth@",
	"otp@",
	"verify@",
	"password-reset@",
	"seguranca@",
}

var (
	// EN + PT 2FA / OTP / verification code patterns
	otpPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(one[- ]time (passcode|password|code|pin)|verification code|security code|login code|sign[- ]?in code|auth(entication)? code|2fa code|mfa code|two[- ]factor|confirmation code|passcode)\b`),
		regexp.MustCompile(`(?i)\b(c[oó]digo de verifica[cç][aã]o|c[oó]digo de seguran[cç]a|c[oó]digo [uú]nico|c[oó]digo de acesso|c[oó]digo de in[ií]cio de sess[aã]o|autentica[cç][aã]o de dois fatores|palavra[- ]passe [uú]nica)\b`),
		regexp.MustCompile(`(?i)\b(your|enter|use)\s+(the\s+)?(code|pin|otp)(\s+is)?\s*[:#]?\s*[A-Z0-9-]{4,10}\b`),
		regexp.MustCompile(`(?i)\b(o seu|insira|utilize)\s+(o\s+)?c[oó]digo(\s+[eé])?\s*[:#]?\s*[A-Z0-9-]{4,10}\b`),
	}

	// EN + PT password reset / account recovery / backup codes patterns
	resetPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(reset your password|password reset|forgot(ten)? your password|change your password|recover your account|account recovery|recovery code(s)?|backup code(s)?|set a new password)\b`),
		regexp.MustCompile(`(?i)\b(redefinir (a sua )?(palavra[- ]passe|senha)|recupera[cç][aã]o de conta|recuperar (a sua )?conta|c[oó]digos? de recupera[cç][aã]o|alterar (a sua )?(palavra[- ]passe|senha)|esqueceu[- ]se da (palavra[- ]passe|senha))\b`),
	}

	// EN + PT magic-link / one-time login / email verification patterns
	magicLinkPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(magic link|one[- ]time (sign[- ]?in|login) link|click (here|below) to (sign in|log in|reset|verify your email)|confirm your (email|sign[- ]?in|login))\b`),
		regexp.MustCompile(`(?i)\b(link m[aá]gico|clique (aqui|abaixo) para (iniciar sess[aã]o|entrar|redefinir|confirmar)|confirmar o seu e-?mail|iniciar sess[aã]o sem palavra[- ]passe)\b`),
	}

	// EN + PT security / new sign-in alert patterns
	securityAlertPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(new sign[- ]?in (from|on|detected)|new login (from|on|detected)|unusual sign[- ]?in|suspicious (sign[- ]?in|login|activity)|security alert|device added to your account)\b`),
		regexp.MustCompile(`(?i)\b(novo in[ií]cio de sess[aã]o|alerta de seguran[cç]a|atividade suspeita na sua conta|novo dispositivo)\b`),
	}

	// Auth URL path markers (inspected BEFORE URL scrubbing)
	authURLPathRe  = regexp.MustCompile(`(?i)/(reset[-_]?password|password[-_]?reset|forgot[-_]?password|magic[-_]?link|verify[-_]?email|confirm[-_]?login|auth/callback|one[-_]?time|otp|mfa|2fa|recover)`)
	authURLParamRe = regexp.MustCompile(`(?i)(^|&)(token|code|otp|reset|magic|verify|sig|signature|auth|nonce|secret)=`)

	// Blocked search query terms (anti-oracle defense)
	blockedQueryPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(2fa|mfa|otp|passcode|magic link|password reset|reset password|verification code|security code|login code|recovery code|backup codes)\b`),
		regexp.MustCompile(`(?i)\b(c[oó]digo de verifica[cç][aã]o|c[oó]digo de seguran[cç]a|redefinir|recupera[cç][aã]o|palavra[- ]passe)\b`),
		regexp.MustCompile(`(?i)(^|\s)in:(drafts|spam|trash)\b`),
		regexp.MustCompile(`(?i)(^|\s)label:no-llm\b`),
	}
)

// IsBlockedSearchQuery returns true if a model-supplied search query attempts
// to probe auth/OTP/reset messages or excluded folders/labels.
func IsBlockedSearchQuery(q string) bool {
	q = core.StripInvisibleUnicode(q)
	for _, re := range blockedQueryPatterns {
		if re.MatchString(q) {
			return true
		}
	}
	return false
}

// Classify evaluates a message through Layer 0 (labels & sender/domain policy)
// and Layer 1 (EN+PT auth/2FA/reset/magic-link/security-alert heuristics).
func Classify(msg MessageInput, policy *core.GmailPolicy, excludeLabelID string) QuarantineDecision {
	// Layer 0a: Label exclusion (fail closed on missing label ID handled by caller).
	for _, lid := range msg.LabelIDs {
		if excludeLabelID != "" && lid == excludeLabelID {
			return QuarantineDecision{Quarantined: true, Reason: "exclude_label"}
		}
		if strings.EqualFold(lid, "DRAFT") {
			return QuarantineDecision{Quarantined: true, Reason: "draft_excluded"}
		}
	}

	// Layer 0b: Sender / domain denylist.
	senderAddr, senderDomain := parseSender(msg.From)
	if senderAddr != "" {
		for _, bs := range policy.BlockedSenders {
			if strings.EqualFold(strings.TrimSpace(bs), senderAddr) {
				return QuarantineDecision{Quarantined: true, Reason: "blocked_sender"}
			}
		}
		for _, lp := range defaultSensitiveLocalParts {
			if strings.HasPrefix(senderAddr, lp) {
				return QuarantineDecision{Quarantined: true, Reason: "sensitive_sender_localpart"}
			}
		}
	}
	if senderDomain != "" {
		if !domainInList(senderDomain, policy.AllowedDomains) {
			if defaultSensitiveDomains[senderDomain] || domainInList(senderDomain, policy.BlockedDomains) {
				return QuarantineDecision{Quarantined: true, Reason: "blocked_domain"}
			}
		}
	}

	// Normalize text for Layer 1 inspection (inspect HTML hrefs BEFORE stripping).
	plainFromHTML, hrefs := core.HTMLToPlainText(msg.HTMLBody)
	combined := strings.Join([]string{
		core.StripInvisibleUnicode(msg.Subject),
		core.StripInvisibleUnicode(msg.Snippet),
		core.StripInvisibleUnicode(msg.PlainBody),
		plainFromHTML,
	}, "\n")

	if d := ClassifyText(combined); d.Quarantined {
		return d
	}

	// Inspect raw hrefs (from HTML) and inline URLs for auth/reset/magic-link tokens.
	for _, rawURL := range hrefs {
		if isAuthURL(rawURL) {
			return QuarantineDecision{Quarantined: true, Reason: "auth_url"}
		}
	}
	if hasAuthURLInText(msg.PlainBody) {
		return QuarantineDecision{Quarantined: true, Reason: "auth_url"}
	}

	return QuarantineDecision{Quarantined: false}
}

// ClassifyText runs Layer 1 auth/OTP/reset/magic-link/security-alert checks on
// arbitrary text (also reused for extracted attachment text!).
func ClassifyText(text string) QuarantineDecision {
	text = core.StripInvisibleUnicode(text)
	for _, re := range otpPatterns {
		if re.MatchString(text) {
			return QuarantineDecision{Quarantined: true, Reason: "otp_2fa"}
		}
	}
	for _, re := range resetPatterns {
		if re.MatchString(text) {
			return QuarantineDecision{Quarantined: true, Reason: "password_reset"}
		}
	}
	for _, re := range magicLinkPatterns {
		if re.MatchString(text) {
			return QuarantineDecision{Quarantined: true, Reason: "magic_link"}
		}
	}
	for _, re := range securityAlertPatterns {
		if re.MatchString(text) {
			return QuarantineDecision{Quarantined: true, Reason: "security_alert"}
		}
	}
	return QuarantineDecision{Quarantined: false}
}

var rawURLScanRe = regexp.MustCompile(`https?://[^\s<>"'\)\]]+`)

func hasAuthURLInText(s string) bool {
	for _, m := range rawURLScanRe.FindAllString(s, 32) {
		if isAuthURL(m) {
			return true
		}
	}
	return false
}

func isAuthURL(raw string) bool {
	u, err := url.Parse(strings.TrimRight(raw, ".,;:!?"))
	if err != nil {
		return false
	}
	if authURLPathRe.MatchString(u.Path) && (u.RawQuery != "" || len(u.Path) > 28) {
		return true
	}
	if authURLPathRe.MatchString(u.Path) && authURLParamRe.MatchString(u.RawQuery) {
		return true
	}
	return false
}

func parseSender(from string) (addr, domain string) {
	from = strings.TrimSpace(from)
	if from == "" {
		return "", ""
	}
	if parsed, err := mail.ParseAddress(from); err == nil {
		addr = strings.ToLower(strings.TrimSpace(parsed.Address))
	} else {
		addr = strings.ToLower(from)
	}
	if idx := strings.LastIndex(addr, "@"); idx >= 0 && idx+1 < len(addr) {
		domain = addr[idx+1:]
	}
	return addr, domain
}

func domainInList(domain string, list []string) bool {
	for _, entry := range list {
		e := strings.ToLower(strings.TrimSpace(entry))
		if e == "" {
			continue
		}
		if domain == e || strings.HasSuffix(domain, "."+e) {
			return true
		}
	}
	return false
}
