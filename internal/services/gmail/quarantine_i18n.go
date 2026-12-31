package gmail

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/joaodrp/gws-guard/internal/core"
	"golang.org/x/net/publicsuffix"
	"golang.org/x/text/unicode/norm"
)

type i18nPhraseRule struct {
	reason   string
	phrase   string
	noSpaces bool // CJK / non-space-delimited scripts use direct substring match
}

// normalizeForQuarantine strips invisible/control characters, applies Unicode NFKC
// (folding ligatures, fullwidth forms, and halfwidth katakana), strips Arabic harakat
// and Hebrew niqqud, maps all Unicode decimal digits to ASCII, folds quotes/dashes
// and Turkish dotted/dotless I, lowercases, and collapses whitespace runs to single spaces.
func normalizeForQuarantine(s string) string {
	return normalizeQuarantineText(s, false)
}

// normalizeLinesForLayout applies the same canonicalization as normalizeForQuarantine
// while preserving line breaks for standalone-OTP layout inspection.
func normalizeLinesForLayout(s string) string {
	return normalizeQuarantineText(s, true)
}

func normalizeQuarantineText(s string, preserveNewlines bool) string {
	s = core.StripInvisibleUnicode(s)
	s = norm.NFKC.String(s)
	if preserveNewlines && strings.ContainsRune(s, '\r') {
		s = strings.ReplaceAll(s, "\r\n", "\n")
		s = strings.ReplaceAll(s, "\r", "\n")
	}

	var b strings.Builder
	b.Grow(len(s))
	prevSpace := false
	prevWasI := false
	for _, r := range s {
		// Strip Arabic harakat/tatweel and Hebrew niqqud/cantillation marks.
		if (r >= 0x064B && r <= 0x065F) || r == 0x0670 || r == 0x0640 ||
			(r >= 0x0591 && r <= 0x05BD) || r == 0x05BF ||
			r == 0x05C1 || r == 0x05C2 || r == 0x05C4 || r == 0x05C5 || r == 0x05C7 {
			continue
		}
		// Fold combining dot above following 'i' (from Turkish 'İ' or decomposed input).
		if r == '\u0307' && prevWasI {
			continue
		}
		if preserveNewlines && r == '\n' {
			b.WriteByte('\n')
			prevSpace = false
			prevWasI = false
			continue
		}
		if unicode.IsSpace(r) {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			prevWasI = false
			continue
		}
		prevSpace = false

		switch r {
		case 'İ', 'ı':
			b.WriteByte('i')
			prevWasI = true
			continue
		case '’', '‘', 'ʼ', 'ʹ', '′', '‛', '`', '´':
			b.WriteByte('\'')
			prevWasI = false
			continue
		case '‐', '‑', '‒', '–', '—', '−', '﹣', '－':
			b.WriteByte('-')
			prevWasI = false
			continue
		}

		if r >= 0x0660 {
			if d, ok := unicodeDecimalDigit(r); ok {
				b.WriteRune(d)
				prevWasI = false
				continue
			}
		}

		r = unicode.ToLower(r)
		b.WriteRune(r)
		prevWasI = (r == 'i')
	}
	return b.String()
}

func unicodeDecimalDigit(r rune) (rune, bool) {
	if r <= 0xFFFF {
		r16 := uint16(r)
		for _, rng := range unicode.Nd.R16 {
			if r16 < rng.Lo {
				return 0, false
			}
			if r16 <= rng.Hi {
				return '0' + rune((r16-rng.Lo)%10), true
			}
		}
		return 0, false
	}
	r32 := uint32(r)
	for _, rng := range unicode.Nd.R32 {
		if r32 < rng.Lo {
			return 0, false
		}
		if r32 <= rng.Hi {
			return '0' + rune((r32-rng.Lo)%10), true
		}
	}
	return 0, false
}

// containsUnicodePhrase matches phrase in normalized text with Unicode-aware
// word boundaries on letter/digit phrase edges (unlike Go regexp's ASCII-only \b)
// for space-delimited scripts, or direct substring match for CJK/non-space scripts.
func containsUnicodePhrase(normText, normPhrase string, noSpaces bool) bool {
	if normPhrase == "" || len(normText) < len(normPhrase) {
		return false
	}
	if noSpaces {
		return strings.Contains(normText, normPhrase)
	}
	firstRune, _ := utf8.DecodeRuneInString(normPhrase)
	lastRune, _ := utf8.DecodeLastRuneInString(normPhrase)
	needLeft := unicode.IsLetter(firstRune) || unicode.IsDigit(firstRune)
	needRight := unicode.IsLetter(lastRune) || unicode.IsDigit(lastRune)

	offset := 0
	for {
		idx := strings.Index(normText[offset:], normPhrase)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(normPhrase)
		leftOK := true
		if needLeft && start > 0 {
			r, _ := utf8.DecodeLastRuneInString(normText[:start])
			leftOK = !unicode.IsLetter(r) && !unicode.IsDigit(r)
		}
		rightOK := true
		if needRight && end < len(normText) {
			r, _ := utf8.DecodeRuneInString(normText[end:])
			rightOK = !unicode.IsLetter(r) && !unicode.IsDigit(r)
		}
		if leftOK && rightOK {
			return true
		}
		// Advance past first rune of this match.
		_, w := utf8.DecodeRuneInString(normText[start:])
		if w <= 0 {
			w = 1
		}
		offset = start + w
	}
}

// multilingualPhraseRules provides deterministic, zero-dependency Layer 1 coverage
// across 20 major languages (in addition to the EN + PT regexes in quarantine.go).
var multilingualPhraseRules = buildI18nRules()

func buildI18nRules() []i18nPhraseRule {
	type group struct {
		reason   string
		noSpaces bool
		phrases  []string
	}
	groups := []group{
		// --- Space-delimited scripts (ES, FR, DE, IT, NL, PL, SV, TR, RU, UK, AR, HI, ID/MS, VI, HE) ---
		{
			reason: "otp_2fa",
			phrases: []string{
				// Spanish
				"código de verificación", "código de seguridad", "código de un solo uso",
				"código de confirmación", "código de autenticación", "código de acceso",
				"código temporal", "contraseña de un solo uso", "verificación en dos pasos",
				// French
				"code de vérification", "code de sécurité", "code à usage unique",
				"code de confirmation", "code d'authentification", "code de connexion",
				"mot de passe à usage unique", "authentification à deux facteurs",
				// German
				"bestätigungscode", "verifizierungscode", "sicherheitscode",
				"einmalcode", "einmalpasswort", "einmalkennwort", "authentifizierungscode",
				"anmeldecode", "prüfcode", "zwei-faktor-authentifizierung",
				// Italian
				"codice di verifica", "codice di sicurezza", "codice monouso",
				"codice di conferma", "codice di autenticazione", "codice di accesso",
				"password monouso", "autenticazione a due fattori",
				// Dutch
				"verificatiecode", "beveiligingscode", "eenmalige code",
				"bevestigingscode", "authenticatiecode", "inlogcode",
				"eenmalig wachtwoord", "tweefactorauthenticatie",
				// Polish
				"kod weryfikacyjny", "kod bezpieczeństwa", "kod jednorazowy",
				"kod potwierdzający", "kod uwierzytelniający", "kod logowania",
				"hasło jednorazowe", "uwierzytelnianie dwuskładnikowe",
				// Swedish
				"verifieringskod", "säkerhetskod", "engångskod",
				"engångslösenord", "bekräftelsekod", "inloggningskod",
				"tvåfaktorsautentisering",
				// Turkish
				"doğrulama kodu", "güvenlik kodu", "tek kullanımlık kod",
				"tek kullanımlık şifre", "onay kodu", "giriş kodu",
				"iki faktörlü kimlik doğrulama",
				// Russian
				"код подтверждения", "код безопасности", "код проверки",
				"одноразовый код", "одноразовый пароль", "код для входа",
				"код аутентификации", "двухфакторная аутентификация",
				// Ukrainian
				"код підтвердження", "код безпеки", "код перевірки",
				"одноразовий код", "одноразовий пароль", "код для входу",
				"двофакторна автентифікація",
				// Arabic
				"رمز التحقق", "كود التحقق", "رمز الأمان", "رمز التفعيل",
				"رمز لمرة واحدة", "كلمة مرور لمرة واحدة", "رمز التأكيد",
				"المصادقة الثنائية",
				// Hindi
				"सत्यापन कोड", "सुरक्षा कोड", "वन-टाइम पासवर्ड",
				"पुष्टि कोड", "प्रमाणीकरण कोड", "एक बार का पासवर्ड",
				// Indonesian / Malay
				"kode verifikasi", "kod pengesahan", "kode keamanan",
				"kode sekali pakai", "kata sandi sekali pakai", "kode konfirmasi",
				"kode autentikasi", "autentikasi dua faktor",
				// Vietnamese
				"mã xác minh", "mã xác nhận", "mã bảo mật", "mã dùng một lần",
				"mật khẩu dùng một lần", "mã đăng nhập", "xác thực hai yếu tố",
				// Hebrew
				"קוד אימות", "קוד האימות", "קוד אבטחה", "קוד האבטחה",
				"קוד חד פעמי", "קוד חד-פעמי", "סיסמה חד פעמית", "סיסמה חד-פעמית",
				"אימות דו-שלבי",
			},
		},
		{
			reason: "password_reset",
			phrases: []string{
				// Spanish
				"restablecer tu contraseña", "restablecer su contraseña", "restablecimiento de contraseña",
				"cambiar tu contraseña", "contraseña temporal", "recuperar tu cuenta",
				"códigos de recuperación", "códigos de respaldo",
				// French
				"réinitialiser votre mot de passe", "réinitialisation du mot de passe",
				"réinitialisation de votre mot de passe", "mot de passe temporaire",
				"récupérer votre compte", "codes de récupération", "codes de secours",
				// German
				"passwort zurücksetzen", "passwort zurückzusetzen", "kennwort zurücksetzen",
				"passwort-zurücksetzung", "temporäres passwort", "konto wiederherstellen",
				"wiederherstellungscodes", "backup-codes",
				// Italian
				"reimposta la password", "reimpostare la password", "reimpostazione della password",
				"password temporanea", "recupera il tuo account", "codici di recupero", "codici di backup",
				// Dutch
				"wachtwoord opnieuw instellen", "wachtwoord resetten", "tijdelijk wachtwoord",
				"account herstellen", "herstelcodes", "back-upcodes",
				// Polish
				"zresetuj hasło", "resetowanie hasła", "zresetować hasło",
				"hasło tymczasowe", "odzyskaj konto", "kody odzyskiwania", "kody zapasowe",
				// Swedish
				"återställ ditt lösenord", "återställning av lösenord", "tillfälligt lösenord",
				"återställningskoder", "reservkoder",
				// Turkish
				"şifrenizi sıfırlayın", "parolanızı sıfırlayın", "şifre sıfırlama", "parola sıfırlama",
				"geçici şifre", "kurtarma kodları", "yedek kodlar",
				// Russian
				"сброс пароля", "сбросить пароль", "сброса пароля", "восстановление пароля",
				"временный пароль", "восстановление аккаунта", "коды восстановления", "резервные коды",
				// Ukrainian
				"скидання пароля", "скинути пароль", "відновлення пароля",
				"тимчасовий пароль", "відновлення облікового запису", "коди відновлення", "резервні коди",
				// Arabic
				"إعادة تعيين كلمة المرور", "تغيير كلمة المرور", "كلمة مرور مؤقتة",
				"استرداد الحساب", "رموز الاسترداد", "رموز احتياطية",
				// Hindi
				"पासवर्ड रीसेट", "खाता पुनर्प्राप्ति", "बैकअप कोड", "अस्थायी पासवर्ड",
				// Indonesian / Malay
				"reset kata sandi", "atur ulang kata sandi", "tetapkan semula kata laluan",
				"kata sandi sementara", "kode pemulihan", "kode cadangan",
				// Vietnamese
				"đặt lại mật khẩu", "khôi phục mật khẩu", "mật khẩu tạm thời",
				"khôi phục tài khoản", "mã khôi phục", "mã dự phòng",
				// Hebrew
				"איפוס סיסמה", "לאפס את הסיסמה", "סיסמה זמנית", "שחזור חשבון", "קודי גיבוי",
			},
		},
		{
			reason: "magic_link",
			phrases: []string{
				"enlace mágico", "enlace de inicio de sesión",
				"lien magique", "lien de connexion",
				"anmeldelink", "magischer link",
				"link magico", "link di accesso",
				"inloglink", "magische link",
				"link logowania", "magiczny link",
				"inloggningslänk",
				"oturum açma bağlantısı",
				"ссылка для входа",
				"посилання для входу",
				"رابط تسجيل الدخول",
				"tautan masuk",
				"liên kết đăng nhập",
				"קישור התחברות",
			},
		},
		{
			reason: "security_alert",
			phrases: []string{
				"alerta de seguridad", "nuevo inicio de sesión", "actividad sospechosa",
				"alerte de sécurité", "nouvelle connexion à votre compte", "nouvelle connexion détectée", "nouvelle connexion depuis", "activité suspecte",
				"sicherheitswarnung", "neue anmeldung bei ihrem konto", "neue anmeldung erkannt", "neue anmeldung von", "verdächtige aktivität",
				"avviso di sicurezza", "nuovo accesso al tuo account", "nuovo accesso rilevato", "nuovo accesso da", "attività sospetta",
				"beveiligingswaarschuwing", "nieuwe aanmelding bij uw account", "nieuwe aanmelding gedetecteerd", "verdachte activiteit",
				"alert bezpieczeństwa", "nowe logowanie na konto", "wykryto nowe logowanie", "podejrzana aktywność",
				"säkerhetsvarning", "ny inloggning på ditt konto", "ny inloggning från", "misstänkt aktivitet",
				"güvenlik uyarısı", "yeni oturum açma", "şüpheli etkinlik",
				"предупреждение безопасности", "новый вход в аккаунт", "подозрительная активность",
				"сповіщення безпеки", "новий вхід в обліковий запис", "новий вхід у ваш акаунт", "підозріла активність",
				"تنبيه أمني", "تسجيل دخول جديد", "نشاط مشبوه",
				"सुरक्षा चेतावनी", "नया साइन-इन", "संदिग्ध गतिविधि",
				"peringatan keamanan", "login baru", "aktivitas mencurigakan",
				"cảnh báo bảo mật", "đăng nhập mới", "hoạt động đáng ngờ",
				"התראת אבטחה", "כניסה חדשה לחשבון", "כניסה חדשה לחשבונך", "זוהתה כניסה חדשה", "פעילות חשודה",
			},
		},
		// --- Non-space-delimited scripts (Chinese Hans/Hant, Japanese, Korean) ---
		{
			reason:   "otp_2fa",
			noSpaces: true,
			phrases: []string{
				// Chinese Simplified & Traditional
				"验证码", "驗證碼", "动态密码", "動態密碼", "一次性密码", "一次性密碼",
				"安全码", "安全碼", "登录代码", "登入代碼", "两步验证", "兩步驟驗證",
				// Japanese
				"確認コード", "認証コード", "セキュリティコード", "ワンタイムパスワード",
				"ワンタイムコード", "パスコード", "2段階認証", "二段階認証",
				// Korean
				"인증 코드", "인증코드", "인증 번호", "인증번호", "보안 코드", "보안코드",
				"일회용 비밀번호", "일회용 코드", "확인 코드", "확인코드", "2단계 인증",
			},
		},
		{
			reason:   "password_reset",
			noSpaces: true,
			phrases: []string{
				"重置密码", "重設密碼", "找回密码", "忘記密碼", "恢复代码", "恢復代碼", "备用码", "備用碼", "临时密码", "臨時密碼",
				"パスワードをリセット", "パスワードのリセット", "パスワードの再設定", "パスワードリセット", "アカウントの復元", "バックアップコード", "リカバリーコード", "仮パスワード",
				"비밀번호 재설정", "비밀번호 초기화", "임시 비밀번호", "복구 코드", "백업 코드", "계정 복구",
			},
		},
		{
			reason:   "security_alert",
			noSpaces: true,
			phrases: []string{
				"安全警报", "安全警示", "异常登录", "異常登入", "新设备登录", "新裝置登入", "可疑活动", "可疑活動",
				"セキュリティアラート", "新しいログイン", "不審なアクティビティ", "新しいデバイスからのログイン",
				"보안 알림", "새 로그인", "의심스러운 활동", "새로운 기기에서 로그인",
			},
		},
	}

	var rules []i18nPhraseRule
	for _, g := range groups {
		for _, p := range g.phrases {
			rules = append(rules, i18nPhraseRule{
				reason:   g.reason,
				phrase:   strings.TrimSpace(normalizeForQuarantine(p)),
				noSpaces: g.noSpaces,
			})
		}
	}
	return rules
}

func classifyMultilingualPhrases(normText string) QuarantineDecision {
	for _, rule := range multilingualPhraseRules {
		if containsUnicodePhrase(normText, rule.phrase, rule.noSpaces) {
			return QuarantineDecision{Quarantined: true, Reason: rule.reason}
		}
	}
	return QuarantineDecision{Quarantined: false}
}

func matchesExtraPhrases(text string, phrases []string) bool {
	if len(phrases) == 0 {
		return false
	}
	return matchesExtraPhrasesNormalized(normalizeForQuarantine(text), phrases)
}

func matchesExtraPhrasesNormalized(normText string, phrases []string) bool {
	if len(phrases) == 0 || normText == "" {
		return false
	}
	for _, p := range phrases {
		np := strings.TrimSpace(normalizeForQuarantine(p))
		if np == "" {
			continue
		}
		noSpaces := false
		for _, r := range np {
			if unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul, unicode.Thai) {
				noSpaces = true
				break
			}
		}
		if containsUnicodePhrase(normText, np, noSpaces) {
			return true
		}
	}
	return false
}

// --- Language-agnostic structural signals ---

// defaultSensitiveSubdomainLabels match dedicated authentication mailer subdomains
// anywhere above the registrable domain (e.g., auth.somebank.de, eu.auth.example.com).
var defaultSensitiveSubdomainLabels = map[string]bool{
	"auth":         true,
	"login":        true,
	"signin":       true,
	"sign-in":      true,
	"sso":          true,
	"otp":          true,
	"2fa":          true,
	"mfa":          true,
	"verify":       true,
	"verification": true,
}

var automatedSubdomainLabels = map[string]bool{
	"account":       true,
	"accounts":      true,
	"id":            true,
	"identity":      true,
	"mail":          true,
	"notify":        true,
	"notifications": true,
}

func subdomainLabels(domain string) []string {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		return nil
	}
	etld1, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil || etld1 == domain || !strings.HasSuffix(domain, "."+etld1) {
		return nil
	}
	sub := strings.TrimSuffix(domain, "."+etld1)
	if sub == "" {
		return nil
	}
	return strings.Split(sub, ".")
}

func isSensitiveSubdomain(domain string) bool {
	for _, label := range subdomainLabels(domain) {
		if defaultSensitiveSubdomainLabels[label] {
			return true
		}
	}
	return false
}

func hasAutomatedSubdomain(domain string) bool {
	for _, label := range subdomainLabels(domain) {
		if automatedSubdomainLabels[label] {
			return true
		}
	}
	return false
}

var (
	standaloneOTPLineRe   = regexp.MustCompile(`^\s*(\d{6,8}|\d{3}[- ]\d{3}|\d{4}[- ]\d{4})\s*$`)
	automatedSenderRe     = regexp.MustCompile(`(?i)^(no[-_.]?reply|do[-_.]?not[-_.]?reply|noreply|mailer|notify|notifications?|alerts?|system|account|accounts|support|info|service|security|auth|verify|admin|identity)[\d._-]*(?:\+[^@]*)?@`)
	nonOTPNumberContextRe = regexp.MustCompile(`(?i)(invoice|receipt|order|tracking|shipment|booking|reservation|ticket|reference|ref\.?|case|customer|member|issue|factura|fatura|rechnung|facture|pedido|commande|bestell|nummer|numero|número|注文番号|受注番号|伝票番号|订单号|訂單號|주문번호|заказ|счет|счёт)`)
)

// looksLikeStandaloneOTP catches OTP emails in ANY language (including languages
// not in the 20-language dictionary) when a short automated email displays a
// standalone 6-8 digit code on its own line without an immediately adjacent
// order/invoice/ticket/reference label.
func looksLikeStandaloneOTP(subject, senderAddr, senderDomain, bodyText string) bool {
	if !automatedSenderRe.MatchString(senderAddr) && !hasAutomatedSubdomain(senderDomain) {
		return false
	}
	normBody := strings.TrimSpace(normalizeLinesForLayout(bodyText))
	if normBody == "" || utf8.RuneCountInString(normBody) > 900 {
		return false
	}
	normSubject := normalizeForQuarantine(subject)
	subjectIsNonOTP := nonOTPNumberContextRe.MatchString(normSubject)

	lines := strings.Split(normBody, "\n")
	for i, line := range lines {
		m := standaloneOTPLineRe.FindStringSubmatch(line)
		if len(m) < 2 {
			continue
		}
		candidate := m[1]
		// Skip if the immediately preceding non-empty line (within 2 lines) labels
		// this number as an order, invoice, booking, ticket, tracking, or reference ID.
		labeledNonOTP := false
		for back := 1; back <= 2 && i-back >= 0; back++ {
			prev := strings.TrimSpace(lines[i-back])
			if prev == "" {
				continue
			}
			if nonOTPNumberContextRe.MatchString(prev) {
				labeledNonOTP = true
			}
			break
		}
		if labeledNonOTP {
			continue
		}
		// Skip if the subject explicitly labels the same number as an order/invoice/ticket ID.
		if subjectIsNonOTP && strings.Contains(normSubject, candidate) {
			continue
		}
		return true
	}
	return false
}
