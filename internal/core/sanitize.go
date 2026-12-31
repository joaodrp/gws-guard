package core

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/net/html"
)

var (
	urlRe           = regexp.MustCompile(`(?i)https?://[^\s<>"'\]]+`)
	hiddenStyleRe   = regexp.MustCompile(`(?i)(display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(\.0+\d*)?\b|font-size\s*:\s*0(\.0+)?\s*(px|pt|em|rem|%)?\b|color\s*:\s*transparent\b)`)
	zeroHeightRe    = regexp.MustCompile(`(?i)(?:^|;)\s*(?:max-)?height\s*:\s*0(\.0+)?\s*(px|pt|em|rem|%)?\s*(?:;|$)`)
	overflowHideRe  = regexp.MustCompile(`(?i)(?:^|;)\s*overflow(?:-[xy])?\s*:\s*hidden\s*(?:;|$)`)
	highEntropyRe   = regexp.MustCompile(`^[A-Za-z0-9._~-]{20,}$`)
	multiBlankRe   = regexp.MustCompile(`\n{3,}`)
	multiSpaceRe   = regexp.MustCompile(`[ \t]{2,}`)
	apiKeyPatterns = []*regexp.Regexp{
		regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}\b`),
		regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`),
		regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
	}
	cardCandidateRe = regexp.MustCompile(`\b(?:\d[ -]?){13,19}\b`)
	ibanRe          = regexp.MustCompile(`\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b`)
)

// StripInvisibleUnicode removes zero-width characters, BiDi overrides, BOMs,
// and Unicode Tag characters (U+E0000..U+E007F, used for ASCII smuggling).
func StripInvisibleUnicode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 0x200B && r <= 0x200F:
			continue
		case r >= 0x202A && r <= 0x202E:
			continue
		case r >= 0x2060 && r <= 0x206F:
			continue
		case r == 0xFEFF || r == 0x00AD:
			continue
		case r >= 0xFE00 && r <= 0xFE0F:
			continue
		case r >= 0xE0000 && r <= 0xE007F:
			continue
		case r >= 0xE0100 && r <= 0xE01EF:
			continue
		case r == '\r':
			continue
		case r != '\n' && r != '\t' && unicode.IsControl(r):
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// HTMLToPlainText conservatively converts HTML into plain text, dropping
// <script>, <style>, <head>, comments, and elements hidden via inline CSS or
// the `hidden` attribute. Also collects raw hrefs for pre-strip inspection.
func HTMLToPlainText(rawHTML string) (plain string, hrefs []string) {
	doc, err := html.Parse(strings.NewReader(rawHTML))
	if err != nil {
		// Fail closed: never return raw unparsed HTML markup.
		return "", nil
	}
	var b strings.Builder
	var walk func(*html.Node, bool)
	walk = func(n *html.Node, hidden bool) {
		if n.Type == html.CommentNode {
			return
		}
		if n.Type == html.ElementNode {
			tag := strings.ToLower(n.Data)
			if tag == "script" || tag == "style" || tag == "head" || tag == "noscript" || tag == "svg" {
				return
			}
			for _, attr := range n.Attr {
				k := strings.ToLower(attr.Key)
				if k == "href" && strings.HasPrefix(strings.ToLower(strings.TrimSpace(attr.Val)), "http") {
					hrefs = append(hrefs, strings.TrimSpace(attr.Val))
				}
				if k == "hidden" || (k == "aria-hidden" && strings.EqualFold(attr.Val, "true")) {
					hidden = true
				}
				if k == "style" && isHiddenStyle(attr.Val) {
					hidden = true
				}
			}
			if hidden {
				return
			}
			if isBlockTag(tag) && b.Len() > 0 {
				b.WriteByte('\n')
			}
		}
		if n.Type == html.TextNode && !hidden {
			b.WriteString(n.Data)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, hidden)
		}
		if n.Type == html.ElementNode && !hidden && isBlockTag(strings.ToLower(n.Data)) {
			b.WriteByte('\n')
		}
	}
	walk(doc, false)
	out := StripInvisibleUnicode(b.String())
	out = multiSpaceRe.ReplaceAllString(out, " ")
	out = multiBlankRe.ReplaceAllString(out, "\n\n")
	return strings.TrimSpace(out), hrefs
}

func isBlockTag(tag string) bool {
	switch tag {
	case "p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "section", "article", "header", "footer", "hr":
		return true
	}
	return false
}

func isHiddenStyle(style string) bool {
	if hiddenStyleRe.MatchString(style) {
		return true
	}
	return zeroHeightRe.MatchString(style) && overflowHideRe.MatchString(style)
}

// trimTrailingURLDelim trims sentence punctuation and unmatched closing parens
// from a regex-matched URL so embedded parens (e.g. Wikipedia links) keep their
// full path and query/fragment still get stripped.
func trimTrailingURLDelim(raw string) (trimmed, suffix string) {
	end := len(raw)
	for end > 0 {
		ch := raw[end-1]
		switch ch {
		case '.', ',', ';', ':', '!', '?':
			end--
		case ')':
			if strings.Count(raw[:end], ")") > strings.Count(raw[:end], "(") {
				end--
			} else {
				return raw[:end], raw[end:]
			}
		default:
			return raw[:end], raw[end:]
		}
	}
	return raw[:end], raw[end:]
}

// ScrubURLs rewrites HTTP(S) URLs to `scheme://host/path`, stripping all query
// parameters and fragments and redacting high-entropy path segments (common in
// magic-link and password-reset URLs). Uses EscapedPath so percent-encoded
// control characters (e.g. %1b) are never decoded into terminal escapes.
func ScrubURLs(s string) string {
	return urlRe.ReplaceAllStringFunc(s, func(raw string) string {
		trimmed, suffix := trimTrailingURLDelim(raw)
		u, err := url.Parse(trimmed)
		if err != nil || u.Host == "" {
			return "[URL_REDACTED]" + suffix
		}
		cleanPath := scrubPathSegments(u.EscapedPath())
		rebuilt := strings.ToLower(u.Scheme) + "://" + u.Host + cleanPath
		if u.RawQuery != "" || u.Fragment != "" {
			rebuilt += " [PARAMS_REDACTED]"
		}
		return rebuilt + suffix
	})
}

func scrubPathSegments(p string) string {
	if p == "" || p == "/" {
		return ""
	}
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		if highEntropyRe.MatchString(seg) && looksHighEntropy(seg) {
			parts[i] = "[TOKEN]"
		}
	}
	return strings.Join(parts, "/")
}

func looksHighEntropy(seg string) bool {
	var digits, upper, lower int
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case r >= 'A' && r <= 'Z':
			upper++
		case r >= 'a' && r <= 'z':
			lower++
		}
	}
	classes := 0
	if digits > 0 {
		classes++
	}
	if upper > 0 {
		classes++
	}
	if lower > 0 {
		classes++
	}
	// Long mixed-class tokens or long hex/base64 strings without readable hyphenated words.
	if classes >= 2 && digits >= 2 {
		return true
	}
	if len(seg) >= 32 && !strings.Contains(seg, "-") {
		return true
	}
	return false
}

// MaskSecrets masks high-confidence API keys, JWTs, Luhn-valid payment cards, and IBANs.
func MaskSecrets(s string) string {
	for _, re := range apiKeyPatterns {
		s = re.ReplaceAllString(s, "[REDACTED:SECRET]")
	}
	s = ibanRe.ReplaceAllString(s, "[REDACTED:IBAN]")
	s = cardCandidateRe.ReplaceAllStringFunc(s, func(m string) string {
		digits := onlyDigits(m)
		if len(digits) >= 13 && len(digits) <= 19 && luhnValid(digits) {
			return "[REDACTED:CARD]"
		}
		return m
	})
	return s
}

func onlyDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func luhnValid(digits string) bool {
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

// SanitizeText runs the full text sanitization pipeline (invisible Unicode -> URL scrub -> secret mask -> final control strip).
func SanitizeText(s string) string {
	s = StripInvisibleUnicode(s)
	s = ScrubURLs(s)
	s = MaskSecrets(s)
	s = StripInvisibleUnicode(s)
	return strings.TrimSpace(s)
}
