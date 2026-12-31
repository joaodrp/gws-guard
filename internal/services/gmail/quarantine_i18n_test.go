package gmail

import (
	"context"
	"strings"
	"testing"
	"unicode"
)

func TestMultilingualQuarantineCoverage20Languages(t *testing.T) {
	cases := []struct {
		lang string
		text string
		want string
	}{
		{"en", "Your verification code is 482910", "otp_2fa"},
		{"pt", "O seu código de confirmação é 482910", "otp_2fa"},
		{"es", "Tu código de verificación es 482910", "otp_2fa"},
		{"es-reset", "Haz clic para restablecer tu contraseña ahora", "password_reset"},
		{"fr", "Votre code de vérification est 482910", "otp_2fa"},
		{"fr-reset", "Demande de réinitialisation du mot de passe", "password_reset"},
		{"fr-alert", "Nouvelle connexion détectée sur votre compte", "security_alert"},
		{"de", "Ihr Bestätigungscode lautet 482910", "otp_2fa"},
		{"de-reset", "Bitte klicken Sie hier, um Ihr Passwort zurückzusetzen", "password_reset"},
		{"de-alert", "Neue Anmeldung bei Ihrem Konto", "security_alert"},
		{"it", "Il tuo codice di verifica è 482910", "otp_2fa"},
		{"nl", "Uw verificatiecode is 482910", "otp_2fa"},
		{"pl", "Twój kod weryfikacyjny to 482910", "otp_2fa"},
		{"sv", "Din verifieringskod är 482910", "otp_2fa"},
		{"tr", "Giriş için Doğrulama Kodu: 482910", "otp_2fa"},
		{"tr-reset", "Şifrenizi sıfırlayın", "password_reset"},
		{"ru", "Ваш код подтверждения: 482910", "otp_2fa"},
		{"ru-reset", "Запрос на сброс пароля для вашей учетной записи", "password_reset"},
		{"uk", "Ваш код підтвердження: 482910", "otp_2fa"},
		{"zh-hans", "您的验证码是 482910，5分钟内有效。", "otp_2fa"},
		{"zh-hant", "您的驗證碼是 482910，請勿洩漏。", "otp_2fa"},
		{"ja", "確認コードは 482910 です。", "otp_2fa"},
		{"ja-reset", "パスワードのリセットをリクエストしました", "password_reset"},
		{"ko", "인증 코드: 482910 (5분 이내 입력)", "otp_2fa"},
		{"ar", "رمز التحقق الخاص بك هو 482910", "otp_2fa"},
		{"hi", "आपका सत्यापन कोड 482910 है।", "otp_2fa"},
		{"id", "Kode verifikasi Anda adalah 482910", "otp_2fa"},
		{"vi", "Mã xác minh của bạn là 482910", "otp_2fa"},
		{"he", "קוד האימות שלך הוא 482910", "otp_2fa"},
	}

	for _, tc := range cases {
		t.Run(tc.lang, func(t *testing.T) {
			d := ClassifyText(tc.text)
			if !d.Quarantined || d.Reason != tc.want {
				t.Fatalf("%s: expected quarantine reason %q for %q, got %+v", tc.lang, tc.want, tc.text, d)
			}
		})
	}
}

func TestAlphanumericOTPAndPromoFalsePositives(t *testing.T) {
	mustBlock := []string{
		"OTP: A1BCDE",
		"2FA: Z9X8Y7",
		"PIN: 4829",
		"Your code is A1BCDE",
		"Your code: A1B2CD",
		"Código: A1B2CD",
		"O seu código é A1BCDE",
		"Use code 482910",
		"Use code G-482910",
		"Enter code 482-910",
		"Enter OTP A1BCDE",
	}
	for _, s := range mustBlock {
		if d := ClassifyText(s); !d.Quarantined || d.Reason != "otp_2fa" {
			t.Errorf("expected otp_2fa quarantine for %q, got %+v", s, d)
		}
	}

	mustAllow := []string{
		"Use code SPRING20 for 20% off today.",
		"Use code SAVE100 at checkout.",
		"Use code BLACKFRIDAY2026 for free shipping.",
		"Your code looks clean. Let's ship it.",
		"Utilize o código VERAO2026 no carrinho.",
	}
	for _, s := range mustAllow {
		if d := ClassifyText(s); d.Quarantined {
			t.Errorf("unexpected false positive (%s) for %q", d.Reason, s)
		}
	}
}

func TestNormalizationVariants(t *testing.T) {
	cases := []struct {
		name string
		text string
		want string
	}{
		{"curly-apostrophe-fr", "Votre code d\u2019authentification est 482910", "otp_2fa"},
		{"wrapped-newline-fr", "Votre code\nde   vérification est 482910", "otp_2fa"},
		{"nbsp-fr", "Votre code\u00a0de\u00a0vérification est 482910", "otp_2fa"},
		{"nfkc-ligature", "Your veri\ufb01cation code is 482910", "otp_2fa"},
		{"halfwidth-katakana", "認証ｺｰﾄﾞ: 482910", "otp_2fa"},
		{"arabic-harakat", "رَمْز التَّحَقُّق: ١٢٣٤٥٦", "otp_2fa"},
		{"hebrew-niqqud", "קוֹד אִימּוּת: 482910", "otp_2fa"},
		{"turkish-ascii-I", "ŞİFRENİZİ SIFIRLAYIN", "password_reset"},
		{"turkish-all-caps-otp", "TEK KULLANIMLIK KOD: 482910", "otp_2fa"},
		{"arabic-indic-digits-otp", "OTP: ١٢٣٤٥٦", "otp_2fa"},
		{"fullwidth-digits-otp", "Your code is ４８２９１０", "otp_2fa"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := ClassifyText(tc.text)
			if !d.Quarantined || d.Reason != tc.want {
				t.Fatalf("%s: expected %q for %q, got %+v", tc.name, tc.want, tc.text, d)
			}
		})
	}

	// Verify Unicode Nd invariant used by unicodeDecimalDigit: every range is stride 1 and length multiple of 10.
	for _, rng := range unicode.Nd.R16 {
		if rng.Stride != 1 || (int(rng.Hi)-int(rng.Lo)+1)%10 != 0 {
			t.Fatalf("unexpected unicode.Nd R16 range: %+v", rng)
		}
	}
	for _, rng := range unicode.Nd.R32 {
		if rng.Stride != 1 || (int(rng.Hi)-int(rng.Lo)+1)%10 != 0 {
			t.Fatalf("unexpected unicode.Nd R32 range: %+v", rng)
		}
	}
}

func TestMultilingualBenignMessagesNotFalsePositives(t *testing.T) {
	benign := []struct {
		lang string
		msg  MessageInput
	}{
		{"es-invoice", MessageInput{From: "facturacion@acme.es", Subject: "Factura #2026-482910", PlainBody: "Adjuntamos su factura mensual de EUR 49.00."}},
		{"fr-meeting", MessageInput{From: "claire@studio.fr", Subject: "Réunion jeudi", PlainBody: "Bonjour, on se retrouve à 14h pour parler du projet."}},
		{"fr-train-connexion", MessageInput{From: "info@sncf.example", Subject: "Horaire", PlainBody: "Une nouvelle connexion ferroviaire ouvre demain."}},
		{"de-workshop-anmeldung", MessageInput{From: "events@verein.de", Subject: "Workshop", PlainBody: "Neue Anmeldung zum Workshop am Freitag."}},
		{"de-order", MessageInput{From: "noreply@shop.de", Subject: "Bestellbestätigung #482910", PlainBody: "Vielen Dank für Ihre Bestellung.\nBestellbestätigung\n482910\nGesamtbetrag: 49,90 EUR."}},
		{"ja-order", MessageInput{From: "noreply@shop.jp", Subject: "ご注文ありがとうございます", PlainBody: "注文番号:\n482910\n商品の発送が完了しました。"}},
		{"en-order-newline", MessageInput{From: "noreply@store.example", Subject: "Order confirmation", PlainBody: "Order #\n482910\nThanks for shopping with us."}},
		{"en-booking-ref", MessageInput{From: "noreply@airline.example", Subject: "Itinerary", PlainBody: "Booking reference\n482910\nHave a great flight."}},
		{"en-code-review", MessageInput{From: "dev@company.example", Subject: "PR #142", PlainBody: "Your code looks clean. Let's ship it."}},
		{"en-promo", MessageInput{From: "marketing@store.example", Subject: "Spring Sale", PlainBody: "Use code SPRING20 or SAVE100 for 20% off today."}},
		{"en-short-noreply-invoice", MessageInput{From: "noreply@billing.example", Subject: "Receipt", PlainBody: "Invoice total: $49.00\nOrder #482910\nThank you."}},
		{"public-suffix-security-co-uk", MessageInput{From: "news@security.co.uk", Subject: "Weekly Advisory", PlainBody: "Here are this week's CVE summaries."}},
		{"public-suffix-auth-co-uk", MessageInput{From: "hello@auth.co.uk", Subject: "Newsletter", PlainBody: "Monthly engineering blog digest."}},
		{"ambiguous-security-subdomain", MessageInput{From: "advisory@security.example.com", Subject: "Patch Tuesday", PlainBody: "Monthly advisory summary."}},
	}
	pol := testPolicy()
	for _, tc := range benign {
		t.Run(tc.lang, func(t *testing.T) {
			if d := Classify(tc.msg, pol, ""); d.Quarantined {
				t.Fatalf("%s: unexpected false positive (%s) for %+v", tc.lang, d.Reason, tc.msg)
			}
		})
	}
}

func TestLanguageAgnosticStructuralOTPAndAuthSubdomain(t *testing.T) {
	pol := testPolicy()

	// 1. Unknown language (Finnish) with standalone 6-digit OTP and +tag noreply sender.
	finnishOTP := MessageInput{
		From:      "noreply+codes@palvelu.fi",
		Subject:   "Kirjautuminen",
		PlainBody: "Hei,\n\n482910\n\nVoimassa 5 minuuttia.",
	}
	if d := Classify(finnishOTP, pol, ""); !d.Quarantined || d.Reason != "structural_otp" {
		t.Fatalf("expected structural_otp for unknown-language standalone OTP, got %+v", d)
	}

	// 2. Spaced 6-digit OTP (482 910) in Greek short noreply email with 3DS currency amount (must NOT bypass!).
	greek3DS := MessageInput{
		From:      "no-reply@bank.gr",
		Subject:   "Πληρωμή 10 EUR",
		PlainBody: "Επιβεβαιώστε 10 EUR:\n482 910\nΛήγει σε 5 λεπτά.",
	}
	if d := Classify(greek3DS, pol, ""); !d.Quarantined || d.Reason != "structural_otp" {
		t.Fatalf("expected structural_otp for 3DS payment OTP with currency, got %+v", d)
	}

	// 3. HTML-only standalone OTP (with non-empty PlainBody stub) and Arabic-Indic digits.
	htmlOTP := MessageInput{
		From:      "noreply@service.example",
		Subject:   "Login",
		PlainBody: "Please view this message in an HTML-capable client.",
		HTMLBody:  "<html><body><p>Hei,</p><p>١٢٣٤٥٦</p><p>Voimassa 5 min.</p></body></html>",
	}
	if d := Classify(htmlOTP, pol, ""); !d.Quarantined || d.Reason != "structural_otp" {
		t.Fatalf("expected structural_otp for HTML standalone Arabic-Indic OTP, got %+v", d)
	}

	// 4. Dedicated auth subdomains (including nested subdomains above public suffix).
	for _, from := range []string{
		"mail@auth.somebank.de",
		"no-reply@login.service.jp",
		"alerts@sso.corp.fr",
		"notice@eu.auth.example.com",
		"bot@mail.login.bank.co.uk",
		"notify@verify.fintech.es",
	} {
		if d := Classify(MessageInput{From: from, Subject: "Notice", PlainBody: "Hello"}, pol, ""); !d.Quarantined || d.Reason != "sensitive_subdomain" {
			t.Fatalf("expected sensitive_subdomain quarantine for %s, got %+v", from, d)
		}
	}

	// 5. User-configurable extra_quarantine_phrases including punctuation edge ("Koodi:").
	customPol := testPolicy()
	customPol.ExtraQuarantinePhrases = []string{"chave móvel digital", "Koodi:"}
	if d := Classify(MessageInput{From: "info@gov.pt", Subject: "Autenticação", PlainBody: "A sua Chave Móvel Digital foi usada."}, customPol, ""); !d.Quarantined || d.Reason != "custom_phrase" {
		t.Fatalf("expected custom_phrase quarantine, got %+v", d)
	}
	if d := Classify(MessageInput{From: "info@palvelu.fi", Subject: "Hei", PlainBody: "Koodi:482910"}, customPol, ""); !d.Quarantined || d.Reason != "custom_phrase" {
		t.Fatalf("expected punctuation-terminated custom phrase to match Koodi:482910, got %+v", d)
	}
	if d := Classify(MessageInput{From: "info@palvelu.fi", Subject: "Hei", PlainBody: "Mykoodi:482910"}, customPol, ""); d.Quarantined {
		t.Fatalf("expected left word boundary to hold for Mykoodi:482910, got %+v", d)
	}
}

func TestAttachmentFilenameAndFullTextCustomPhrases(t *testing.T) {
	pol := testPolicy()
	pol.ExtraQuarantinePhrases = []string{"secret-project-phoenix"}

	// Sensitive multilingual attachment filename must quarantine parent message.
	msg := MessageInput{
		From:            "colleague@acme.com",
		Subject:         "Files",
		PlainBody:       "See attached.",
		AttachmentNames: []string{"验证码482910.txt"},
	}
	if d := Classify(msg, pol, ""); !d.Quarantined || d.Reason != "otp_2fa" {
		t.Fatalf("expected parent message quarantined on sensitive attachment filename, got %+v", d)
	}

	// Custom phrase in attachment filename quarantines parent message.
	msgCustom := MessageInput{
		From:            "colleague@acme.com",
		Subject:         "Files",
		PlainBody:       "See attached.",
		AttachmentNames: []string{"secret-project-phoenix.txt"},
	}
	if d := Classify(msgCustom, pol, ""); !d.Quarantined || d.Reason != "custom_phrase" {
		t.Fatalf("expected parent message quarantined on custom-phrase attachment filename, got %+v", d)
	}

	// Custom phrase appearing AFTER the 64 KiB truncation boundary in extracted text must still quarantine.
	largeText := strings.Repeat("benign line of text\n", 4000) + "\nsecret-project-phoenix\n"
	if len(largeText) <= maxExtractedTextChars {
		t.Fatalf("test fixture not larger than truncation cap (%d)", len(largeText))
	}
	_, qd, err := ProcessAttachment(context.Background(), "notes.txt", "text/plain", []byte(largeText), false, pol.ExtraQuarantinePhrases...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !qd.Quarantined || qd.Reason != "custom_phrase" {
		t.Fatalf("expected custom_phrase quarantine past 64 KiB boundary, got %+v", qd)
	}
}

func TestMultilingualBlockedSearchQueries(t *testing.T) {
	extra := []string{"chave móvel digital"}
	blocked := []string{
		"验证码",
		"code de vérification",
		"Bestätigungscode",
		"ŞİFRENİZİ SIFIRLAYIN",
		"chave movel", // sanity check below: exact phrase is "chave móvel digital"
		"Chave Móvel Digital",
	}
	for _, q := range blocked {
		if q == "chave movel" {
			if IsBlockedSearchQueryWithPhrases(q, "No-LLM", extra) {
				t.Errorf("unexpected block for partial phrase %q", q)
			}
			continue
		}
		if !IsBlockedSearchQueryWithPhrases(q, "No-LLM", extra) {
			t.Errorf("expected query %q to be blocked", q)
		}
	}
	if IsBlockedSearchQueryWithPhrases("from:acme.fr facture avril", "No-LLM", extra) {
		t.Error("benign multilingual search query was wrongly blocked")
	}
}

func BenchmarkClassifyText1MiB(b *testing.B) {
	payload := strings.Repeat("Regular business correspondence about quarterly planning and invoices. ", 15000)
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if d := ClassifyText(payload); d.Quarantined {
			b.Fatalf("unexpected quarantine: %+v", d)
		}
	}
}
