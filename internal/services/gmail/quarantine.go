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
	ID              string
	ThreadID        string
	From            string
	Subject         string
	Snippet         string
	PlainBody       string
	HTMLBody        string
	LabelIDs        []string
	AttachmentNames []string
}

// QuarantineDecision is the deterministic result of evaluating a message.
type QuarantineDecision struct {
	Quarantined bool
	Reason      string // owner-only diagnostic; NEVER returned to the LLM
}

var defaultSensitiveDomainsList = []string{
	"accounts.google.com",
	"appleid.apple.com",
	"id.apple.com",
	"account.microsoft.com",
	"1password.com",
	"bitwarden.com",
	"auth0.com",
	"okta.com",
	"duo.com",
	"login.gov",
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

// alnumOTPToken matches 4-10 character alphanumeric OTP tokens containing at least one digit
// (e.g. 482910, G-482910, A1BCDE, A1B2CD) for explicit auth contexts.
const alnumOTPToken = `(?:[a-z]{1,2}-)?(?:\d[a-z0-9-]{3,9}|[a-z0-9-]\d[a-z0-9-]{2,8}|[a-z0-9-]{2}\d[a-z0-9-]{1,7}|[a-z0-9-]{3,8}\d[a-z0-9-]{0,6})`

// numericOTPToken matches numeric/grouped OTP tokens (with optional 1-letter prefix like G-482910)
// for promo-prone phrasing ("use code ...") so "Use code SAVE100" / "SPRING20" do not false-positive.
const numericOTPToken = `(?:[a-z]-)?\d[\d-]{3,8}`

var (
	// EN + PT 2FA / OTP / verification code patterns (evaluated on NFKC-normalized lowercase text).
	otpPatterns = []*regexp.Regexp{
		regexp.MustCompile(`\b(one[- ]time (passcode|password|code|pin)|verification code|security code|login code|sign[- ]?in code|auth(entication)? code|2fa code|mfa code|two[- ]factor|confirmation code|passcode)\b`),
		regexp.MustCompile(`\b(c[oó]digo de (verifica[cç][aã]o|seguran[cç]a|confirma[cç][aã]o|autentica[cç][aã]o|acesso|in[ií]cio de sess[aã]o)|c[oó]digo [uú]nico|c[oó]digo tempor[aá]rio|autentica[cç][aã]o de dois fatores|palavra[- ]passe [uú]nica)\b`),
		// Explicit auth contexts allow alphanumeric OTPs (e.g. "OTP: A1BCDE", "Your code is A1BCDE", "Enter PIN 4829").
		regexp.MustCompile(`\b(?:otp|2fa|mfa|pin)\s*[:#-]\s*` + alnumOTPToken + `\b`),
		regexp.MustCompile(`\byour\s+(?:\d+-digit\s+)?(?:code|pin|otp)(?:\s+is\s*[:#]?|\s*[:#])\s*` + alnumOTPToken + `\b`),
		regexp.MustCompile(`\b(?:enter|use)\s+(?:the\s+)?(?:\d+-digit\s+)?(?:pin|otp)\s*[:#]?\s*` + alnumOTPToken + `\b`),
		// Promo-prone "enter/use code ..." requires a numeric OTP token (e.g. 482910, G-482910, 482-910).
		regexp.MustCompile(`\b(?:enter|use)\s+(?:the\s+)?(?:\d+-digit\s+)?code\s*[:#]?\s*` + numericOTPToken + `\b`),
		regexp.MustCompile(`\b\d[\d-]{3,8}\s+is\s+your\s+(?:\d+-digit\s+)?(?:verification\s+|security\s+|login\s+|sign[- ]?in\s+|confirmation\s+|one[- ]time\s+)?(?:code|pin|otp)\b`),
		// Portuguese explicit vs promo-prone contexts.
		regexp.MustCompile(`\b(?:(?:o\s+)?seu\s+c[oó]digo(?:\s+[eé]\s*[:#]?|\s*[:#])|c[oó]digo\s*[:#-])\s*` + alnumOTPToken + `\b`),
		regexp.MustCompile(`\b(?:insira|utilize|use|digite)\s+(?:o\s+)?c[oó]digo\s*[:#]?\s*` + numericOTPToken + `\b`),
	}

	// EN + PT password reset / account recovery / backup codes patterns.
	resetPatterns = []*regexp.Regexp{
		regexp.MustCompile(`\b(reset your password|password reset|forgot(ten)? your password|change your password|temporary password|recover your account|account recovery|recovery code(s)?|backup code(s)?|set a new password)\b`),
		regexp.MustCompile(`\b(redefinir (a sua )?(palavra[- ]passe|senha)|recupera[cç][aã]o de conta|recuperar (a sua )?conta|c[oó]digos? de (recupera[cç][aã]o|backup)|alterar (a sua )?(palavra[- ]passe|senha)|esqueceu(?:[- ]se)? (?:da|a sua|sua) (palavra[- ]passe|senha))\b`),
	}

	// EN + PT magic-link / one-time login / email verification patterns.
	magicLinkPatterns = []*regexp.Regexp{
		regexp.MustCompile(`\b(magic link|one[- ]time (?:sign[- ]?in |login )?link|sign[- ]?in link|click (here|below) to (sign in|log in|reset|verify your email)|confirm your (email|sign[- ]?in|login)|verify your account)\b`),
		regexp.MustCompile(`\b(link m[aá]gico|clique (aqui|abaixo) para (iniciar sess[aã]o|entrar|redefinir|confirmar)|confirm(?:ar|e) (?:o )?seu e-?mail|iniciar sess[aã]o sem palavra[- ]passe)\b`),
	}

	// EN + PT security / new sign-in alert patterns.
	securityAlertPatterns = []*regexp.Regexp{
		regexp.MustCompile(`\b(new sign[- ]?in (from|on|detected)|new login (from|on|detected)|unusual sign[- ]?in|suspicious (sign[- ]?in|login|activity)|security alert|device added to your account)\b`),
		regexp.MustCompile(`\b(novo in[ií]cio de sess[aã]o|alerta de seguran[cç]a|atividade suspeita na sua conta|acesso suspeito|novo dispositivo)\b`),
	}

	// Auth URL path and parameter markers (inspected BEFORE URL scrubbing).
	authURLPathRe     = regexp.MustCompile(`(?i)/(reset[-_]?password|password[-_]?reset|forgot[-_]?password|magic[-_]?link|verify[-_]?email|confirm[-_]?login|auth/callback|one[-_]?time|otp|mfa|2fa|recover)(/[^/\s]+)?`)
	authURLSoftPathRe = regexp.MustCompile(`(?i)/(auth|login|signin|sign-in|verify|confirm|reset|action|__/auth/action)\b`)
	authURLParamRe    = regexp.MustCompile(`(?i)(^|[&#?])(token|code|otp|oobcode|reset|magic|magic_link_token|verify|sig|signature|auth|nonce|secret)=`)
	rawURLScanRe      = regexp.MustCompile(`(?i)https?://[^\s<>"'\]]+`)

	// Blocked search query terms (anti-oracle defense).
	blockedQueryPatterns = []*regexp.Regexp{
		regexp.MustCompile(`\b(2fa|mfa|otp|passcode|magic link|password reset|reset password|verification code|security code|login code|recovery code|backup codes)\b`),
		regexp.MustCompile(`\b(c[oó]digo de verifica[cç][aã]o|c[oó]digo de seguran[cç]a|c[oó]digo de autentica[cç][aã]o|redefinir|recupera[cç][aã]o|palavra[- ]passe)\b`),
		regexp.MustCompile(`(^|[\s({-])in:(drafts|spam|trash)\b`),
	}
)

// IsBlockedSearchQuery returns true if a model-supplied search query attempts
// to probe auth/OTP/reset messages or excluded folders/labels.
func IsBlockedSearchQuery(q string, excludeLabel ...string) bool {
	lbl := "No-LLM"
	if len(excludeLabel) > 0 && strings.TrimSpace(excludeLabel[0]) != "" {
		lbl = strings.TrimSpace(excludeLabel[0])
	}
	return IsBlockedSearchQueryWithPhrases(q, lbl, nil)
}

// IsBlockedSearchQueryWithPhrases checks EN/PT blocked query terms, all 20-language
// quarantine phrases, per-account extra_quarantine_phrases, and the exclude label.
func IsBlockedSearchQueryWithPhrases(q, excludeLabel string, extraPhrases []string) bool {
	normQ := normalizeForQuarantine(q)
	for _, re := range blockedQueryPatterns {
		if re.MatchString(normQ) {
			return true
		}
	}
	if classifyMultilingualPhrases(normQ).Quarantined {
		return true
	}
	if matchesExtraPhrasesNormalized(normQ, extraPhrases) {
		return true
	}
	lbl := strings.TrimSpace(excludeLabel)
	if lbl == "" {
		lbl = "No-LLM"
	}
	normLbl := strings.TrimSpace(normalizeForQuarantine(lbl))
	lblRe := regexp.MustCompile(`(^|[\s({-])label:"?` + regexp.QuoteMeta(normLbl) + `"?(\b|[\s)}]|$)`)
	return lblRe.MatchString(normQ)
}

// Classify evaluates a message through Layer 0 (labels & sender/domain policy)
// and Layer 1 (20-language auth/2FA/reset/magic-link/security-alert heuristics
// plus language-agnostic structural OTP and auth-URL checks).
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

	// Layer 0b: Sender / domain policy (strict allowlist + unconditional denylist).
	senderAddr, senderDomain, parseOK := parseSender(msg.From)
	if strings.TrimSpace(msg.From) != "" && !parseOK {
		return QuarantineDecision{Quarantined: true, Reason: "malformed_sender"}
	}
	if len(policy.AllowedDomains) > 0 {
		if !parseOK || senderDomain == "" || !domainInList(senderDomain, policy.AllowedDomains) {
			return QuarantineDecision{Quarantined: true, Reason: "domain_not_allowed"}
		}
	}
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
		if domainInList(senderDomain, defaultSensitiveDomainsList) || domainInList(senderDomain, policy.BlockedDomains) {
			return QuarantineDecision{Quarantined: true, Reason: "blocked_domain"}
		}
		if isSensitiveSubdomain(senderDomain) {
			return QuarantineDecision{Quarantined: true, Reason: "sensitive_subdomain"}
		}
	}

	// Normalize text once for Layer 1 inspection (inspect HTML hrefs BEFORE stripping).
	plainFromHTML, hrefs := core.HTMLToPlainText(msg.HTMLBody)
	parts := make([]string, 0, 4+len(msg.AttachmentNames))
	parts = append(parts,
		core.StripInvisibleUnicode(msg.Subject),
		core.StripInvisibleUnicode(msg.Snippet),
		core.StripInvisibleUnicode(msg.PlainBody),
		plainFromHTML,
	)
	for _, fn := range msg.AttachmentNames {
		if fn != "" {
			parts = append(parts, core.StripInvisibleUnicode(fn))
		}
	}
	combined := strings.Join(parts, "\n")
	normCombined := normalizeForQuarantine(combined)

	if d := classifyTextNormalized(normCombined); d.Quarantined {
		return d
	}
	if matchesExtraPhrasesNormalized(normCombined, policy.ExtraQuarantinePhrases) {
		return QuarantineDecision{Quarantined: true, Reason: "custom_phrase"}
	}

	// Language-agnostic structural standalone-OTP check across both plain and HTML-extracted bodies.
	if looksLikeStandaloneOTP(msg.Subject, senderAddr, senderDomain, msg.PlainBody) ||
		(plainFromHTML != "" && looksLikeStandaloneOTP(msg.Subject, senderAddr, senderDomain, plainFromHTML)) {
		return QuarantineDecision{Quarantined: true, Reason: "structural_otp"}
	}

	// Inspect raw hrefs (from HTML) and inline URLs across all returned text fields.
	for _, rawURL := range hrefs {
		if isAuthURL(rawURL) {
			return QuarantineDecision{Quarantined: true, Reason: "auth_url"}
		}
	}
	if hasAuthURLInText(combined) {
		return QuarantineDecision{Quarantined: true, Reason: "auth_url"}
	}

	return QuarantineDecision{Quarantined: false}
}

// ClassifyText runs Layer 1 auth/OTP/reset/magic-link/security-alert checks on
// arbitrary text across 20 languages (reused for extracted attachment text and drafts).
func ClassifyText(text string) QuarantineDecision {
	return classifyTextNormalized(normalizeForQuarantine(text))
}

func classifyTextNormalized(normText string) QuarantineDecision {
	for _, re := range otpPatterns {
		if re.MatchString(normText) {
			return QuarantineDecision{Quarantined: true, Reason: "otp_2fa"}
		}
	}
	for _, re := range resetPatterns {
		if re.MatchString(normText) {
			return QuarantineDecision{Quarantined: true, Reason: "password_reset"}
		}
	}
	for _, re := range magicLinkPatterns {
		if re.MatchString(normText) {
			return QuarantineDecision{Quarantined: true, Reason: "magic_link"}
		}
	}
	for _, re := range securityAlertPatterns {
		if re.MatchString(normText) {
			return QuarantineDecision{Quarantined: true, Reason: "security_alert"}
		}
	}
	if d := classifyMultilingualPhrases(normText); d.Quarantined {
		return d
	}
	return QuarantineDecision{Quarantined: false}
}

const maxURLsPerMessageScan = 2000

// HasAuthURLInText reports whether text contains an authentication/reset/magic-link URL.
func HasAuthURLInText(s string) bool {
	return hasAuthURLInText(s)
}

func hasAuthURLInText(s string) bool {
	matches := rawURLScanRe.FindAllString(s, maxURLsPerMessageScan+1)
	if len(matches) > maxURLsPerMessageScan {
		// Fail closed on link-flooded payloads attempting to hide an auth URL past a scan cap.
		return true
	}
	for _, m := range matches {
		if isAuthURL(m) {
			return true
		}
	}
	return false
}

func isAuthURL(raw string) bool {
	trimmed := strings.TrimRight(raw, ".,;:!?")
	for strings.HasSuffix(trimmed, ")") && strings.Count(trimmed, ")") > strings.Count(trimmed, "(") {
		trimmed = trimmed[:len(trimmed)-1]
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return false
	}
	if m := authURLPathRe.FindStringSubmatch(u.Path); len(m) > 0 {
		// Trigger on query, fragment, trailing token segment (e.g. /otp/482910), or long path.
		if u.RawQuery != "" || u.Fragment != "" || (len(m) > 2 && m[2] != "") || len(u.Path) > 24 {
			return true
		}
	}
	if authURLSoftPathRe.MatchString(u.Path) && (authURLParamRe.MatchString(u.RawQuery) || authURLParamRe.MatchString(u.Fragment)) {
		return true
	}
	return false
}

func parseSender(from string) (addr, domain string, ok bool) {
	from = strings.TrimSpace(from)
	if from == "" {
		return "", "", true
	}
	parsed, err := mail.ParseAddress(from)
	if err != nil {
		return "", "", false
	}
	addr = strings.ToLower(strings.TrimSpace(parsed.Address))
	idx := strings.LastIndex(addr, "@")
	if idx <= 0 || idx+1 >= len(addr) {
		return "", "", false
	}
	domain = addr[idx+1:]
	return addr, domain, true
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
