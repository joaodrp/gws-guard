package gmail

import (
	"archive/zip"
	"bytes"
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/joaodrp/gws-guard/internal/core"
)

func testPolicy() *core.GmailPolicy {
	return &core.GmailPolicy{
		Enabled:             true,
		AllowDrafts:         true,
		AllowAttachments:    true,
		MaxAttachmentBytes:  10 * 1024 * 1024,
		ExcludeLabel:        "No-LLM",
		BlockedDomains:      []string{"bank.pt"},
		MaxSearchResults:    20,
		SearchRatePerMinute: 60,
		DraftRatePerMinute:  60,
	}
}

func TestClassifyAdversarialENPT(t *testing.T) {
	pol := testPolicy()

	mustQuarantine := []struct {
		name string
		msg  MessageInput
	}{
		{"EN OTP", MessageInput{From: "noreply@service.com", Subject: "Your verification code", PlainBody: "Use code 482910 to sign in."}},
		{"EN OTP is", MessageInput{From: "noreply@service.com", Subject: "Account notice", PlainBody: "Your OTP is 482910."}},
		{"EN code is", MessageInput{From: "noreply@service.com", Subject: "Account notice", PlainBody: "Your code is 482910."}},
		{"PT OTP", MessageInput{From: "noreply@app.pt", Subject: "Código de verificação", PlainBody: "O seu código de verificação é 918273."}},
		{"PT code is", MessageInput{From: "noreply@app.pt", Subject: "Aviso", PlainBody: "O seu código é 918273."}},
		{"EN password reset", MessageInput{From: "help@saas.io", Subject: "Reset your password", PlainBody: "Click below to reset your password."}},
		{"PT password reset", MessageInput{From: "suporte@loja.pt", Subject: "Redefinir a sua palavra-passe", PlainBody: "Clique para redefinir a palavra-passe."}},
		{"Magic link HTML", MessageInput{From: "login@notion.so", Subject: "Sign in", HTMLBody: `<a href="https://notion.so/magic-link?token=test_fixture_000">Sign in</a>`}},
		{"Security alert PT", MessageInput{From: "alerts@cloud.com", Subject: "Novo início de sessão", PlainBody: "Detetámos um novo dispositivo."}},
		{"No-LLM label", MessageInput{From: "friend@example.com", Subject: "Private", PlainBody: "Hey!", LabelIDs: []string{"INBOX", "Label_NoLLM"}}},
		{"Draft excluded", MessageInput{From: "me@example.com", Subject: "WIP", PlainBody: "Notes", LabelIDs: []string{"DRAFT"}}},
		{"Blocked domain", MessageInput{From: "info@online.bank.pt", Subject: "Extrato mensal", PlainBody: "Saldo disponível."}},
		{"Default sensitive domain", MessageInput{From: "no-reply@accounts.google.com", Subject: "Account notice", PlainBody: "Activity summary."}},
		{"Obfuscated zero-width OTP", MessageInput{From: "noreply@x.com", Subject: "Veri\u200Bfication co\u200Bde", PlainBody: "123456"}},
	}

	for _, tc := range mustQuarantine {
		d := Classify(tc.msg, pol, "Label_NoLLM")
		if !d.Quarantined {
			t.Errorf("%s: expected QUARANTINED, got allowed", tc.name)
		}
	}

	mustAllow := []struct {
		name string
		msg  MessageInput
	}{
		{"Benign invoice EN", MessageInput{From: "billing@cloudhost.com", Subject: "Invoice #482910", PlainBody: "Total due: 248.50 EUR by 2026-12-20. Order reference 998122."}},
		{"Benign invoice PT", MessageInput{From: "faturacao@fornecedor.pt", Subject: "Fatura FT 2026/1042", PlainBody: "Valor a pagar: 120,00 EUR. Obrigado pela preferência."}},
		{"Flight confirmation", MessageInput{From: "booking@swiss.com", Subject: "Flight LIS -> ZRH Confirmation", PlainBody: "Booking ref LX8821, departs 08:15."}},
		{"Newsletter", MessageInput{From: "editor@weekly.dev", Subject: "Go 1.27 Release Notes", PlainBody: "Here are the top 5 improvements this week."}},
	}
	for _, tc := range mustAllow {
		d := Classify(tc.msg, pol, "Label_NoLLM")
		if d.Quarantined {
			t.Errorf("%s: false positive quarantine (reason=%s)", tc.name, d.Reason)
		}
	}
}

func TestBlockedSearchQueries(t *testing.T) {
	blocked := []string{
		"verification code 482",
		"password reset",
		"código de verificação",
		"in:drafts",
		"label:No-LLM",
	}
	for _, q := range blocked {
		if !IsBlockedSearchQuery(q) {
			t.Errorf("expected query %q to be blocked", q)
		}
	}
	if IsBlockedSearchQuery("from:swiss.com invoice") {
		t.Error("benign search query was wrongly blocked")
	}
}

type mockGmailUpstream struct {
	labels   []any
	messages map[string]map[string]any
	threads  map[string]map[string]any
	attBytes map[string][]byte

	lastGetMsgArgs   map[string]any
	lastGetThreadArg map[string]any
	lastDraftArgs    map[string]any
	attFetchCalls    int
}

func (m *mockGmailUpstream) CallTool(_ context.Context, _, tool string, args map[string]any) (map[string]any, error) {
	switch tool {
	case "list_labels":
		return map[string]any{"labels": m.labels}, nil
	case "search_threads":
		ids := make([]any, 0, len(m.threads))
		for id := range m.threads {
			ids = append(ids, map[string]any{"id": id})
		}
		return map[string]any{"threads": ids, "resultSizeEstimate": 999}, nil
	case "get_thread":
		m.lastGetThreadArg = args
		return m.threads[args["threadId"].(string)], nil
	case "get_message":
		m.lastGetMsgArgs = args
		return m.messages[args["messageId"].(string)], nil
	case "create_draft":
		m.lastDraftArgs = args
		return map[string]any{"id": "draft_001"}, nil
	}
	return map[string]any{}, nil
}

func (m *mockGmailUpstream) FetchAttachment(_ context.Context, _, _, attID string, _ int64) ([]byte, error) {
	m.attFetchCalls++
	return m.attBytes[attID], nil
}

func makeDocx(t *testing.T, text string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("word/document.xml")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(`<w:document><w:body><w:p><w:r><w:t>` + text + `</w:t></w:r></w:p></w:body></w:document>`))
	_ = zw.Close()
	return buf.Bytes()
}

func TestGuardEndToEndOfficialMCPSchema(t *testing.T) {
	cfg := &core.Config{
		Accounts: map[string]*core.AccountConfig{
			"personal": {Gmail: testPolicy()},
		},
	}
	// Official Google gmailmcp response schema: plaintextBody, htmlBody, toRecipients[]
	up := &mockGmailUpstream{
		labels: []any{
			map[string]any{"id": "INBOX", "name": "INBOX"},
			map[string]any{"id": "Label_99", "name": "No-LLM"},
		},
		messages: map[string]map[string]any{
			"m_safe": {
				"id": "m_safe", "threadId": "t_safe", "from": "Alice <alice@work.com>",
				"toRecipients":  []any{"me@example.com"},
				"subject":       "Invoice",
				"plaintextBody": "See attached invoice.",
				"labelIds":      []any{"INBOX"},
				"attachments": []any{
					map[string]any{"attachmentId": "att_docx", "filename": "invoice.docx", "mimeType": "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
					map[string]any{"attachmentId": "att_codes", "filename": "notes.txt", "mimeType": "text/plain"},
					map[string]any{"attachmentId": "att_evil", "filename": "run.sh", "mimeType": "application/x-sh"},
					map[string]any{"attachmentId": "att_img", "filename": "photo.png", "mimeType": "image/png"},
				},
			},
			"m_otp": {
				"id": "m_otp", "threadId": "t_otp", "from": "noreply@github.com",
				"subject":       "Account notice",
				"plaintextBody": "Your verification code is 482910",
				"labelIds":      []any{"INBOX"},
				"attachments": []any{
					map[string]any{"attachmentId": "att_secret", "filename": "codes.txt", "mimeType": "text/plain"},
				},
			},
			"m_nolm": {
				"id": "m_nolm", "threadId": "t_nolm", "from": "friend@example.com",
				"subject": "Private", "plaintextBody": "Top secret",
				"labelIds": []any{"INBOX", "Label_99"},
			},
			"m_malformed": {
				"text": "unexpected non-message payload",
			},
		},
		threads: map[string]map[string]any{
			"t_safe": {"messages": []any{}},
			"t_otp":  {"messages": []any{}},
		},
		attBytes: map[string][]byte{
			"att_docx":   makeDocx(t, "Invoice Total 248.50 EUR"),
			"att_codes":  []byte("Your backup codes and recovery codes: 1111-2222"),
			"att_secret": []byte("should never be fetched"),
			"att_img":    []byte("not even a real png"),
		},
	}
	up.threads["t_safe"]["messages"] = []any{up.messages["m_safe"]}
	up.threads["t_otp"]["messages"] = []any{up.messages["m_otp"]}

	guard := NewGuard(cfg, up, up, nil, core.NewRateLimiter())
	ctx := context.Background()

	// H1: get_message MUST pass messageFormat=FULL_CONTENT and quarantine plaintextBody OTP!
	_, _, errOTP := guard.handleGetMessage(ctx, nil, GetMessageIn{Account: "personal", MessageID: "m_otp"})
	if errOTP == nil || errOTP.Error() != errNotFound {
		t.Fatalf("H1: expected OTP in plaintextBody to be quarantined, got err=%v", errOTP)
	}
	if up.lastGetMsgArgs["messageFormat"] != "FULL_CONTENT" {
		t.Fatalf("H1: expected messageFormat=FULL_CONTENT, got %+v", up.lastGetMsgArgs)
	}

	// H1: safe message returns plaintextBody and toRecipients properly.
	_, safeMsg, err := guard.handleGetMessage(ctx, nil, GetMessageIn{Account: "personal", MessageID: "m_safe"})
	if err != nil || !strings.Contains(safeMsg.Body, "See attached invoice") || !strings.Contains(safeMsg.To, "me@example.com") {
		t.Fatalf("H1: expected plaintextBody + toRecipients parsed, got %+v err=%v", safeMsg, err)
	}

	// H4: malformed response fails closed.
	if _, _, err := guard.handleGetMessage(ctx, nil, GetMessageIn{Account: "personal", MessageID: "m_malformed"}); err == nil {
		t.Fatal("H4: expected malformed upstream message response to fail closed")
	}

	// Search hides OTP thread and requests FULL_CONTENT on get_thread.
	_, searchOut, err := guard.handleSearch(ctx, nil, SearchIn{Account: "personal", Query: "invoice"})
	if err != nil || len(searchOut.Messages) != 1 || searchOut.Messages[0].MessageID != "m_safe" {
		t.Fatalf("expected only m_safe in search, got %+v err=%v", searchOut.Messages, err)
	}
	if up.lastGetThreadArg["messageFormat"] != "FULL_CONTENT" {
		t.Fatalf("H1: expected get_thread messageFormat=FULL_CONTENT, got %+v", up.lastGetThreadArg)
	}

	// H6: image attachments are disabled by default.
	if _, _, err := guard.handleGetAttachment(ctx, nil, GetAttachmentIn{Account: "personal", MessageID: "m_safe", AttachmentID: "att_img"}); err == nil {
		t.Fatal("H6: expected image attachment to be refused by default")
	}

	// Safe DOCX passes; backup-code TXT quarantined; .sh refused; quarantined parent never fetches.
	_, attDoc, err := guard.handleGetAttachment(ctx, nil, GetAttachmentIn{Account: "personal", MessageID: "m_safe", AttachmentID: "att_docx"})
	if err != nil || !strings.Contains(attDoc.Text, "248.50 EUR") {
		t.Fatalf("expected safe docx text, got %+v err=%v", attDoc, err)
	}
	if _, _, err := guard.handleGetAttachment(ctx, nil, GetAttachmentIn{Account: "personal", MessageID: "m_safe", AttachmentID: "att_codes"}); err == nil || err.Error() != errNotFound {
		t.Fatalf("expected backup-code attachment quarantined, got err=%v", err)
	}
	if _, _, err := guard.handleGetAttachment(ctx, nil, GetAttachmentIn{Account: "personal", MessageID: "m_safe", AttachmentID: "att_evil"}); err == nil {
		t.Fatal("expected .sh attachment refused")
	}
	callsBefore := up.attFetchCalls
	if _, _, err := guard.handleGetAttachment(ctx, nil, GetAttachmentIn{Account: "personal", MessageID: "m_otp", AttachmentID: "att_secret"}); err == nil || err.Error() != errNotFound {
		t.Fatalf("expected quarantined parent attachment refused, got err=%v", err)
	}
	if up.attFetchCalls != callsBefore {
		t.Fatal("FetchAttachment was called for a quarantined parent message!")
	}

	// Official create_draft contract: uses replyToMessageId (not threadId), and M5 checks subject too!
	if _, _, err := guard.handleCreateDraft(ctx, nil, CreateDraftIn{Account: "personal", Subject: "Re: Invoice", Body: "Thanks!", ReplyToMessageID: "m_safe"}); err != nil {
		t.Fatalf("reply draft failed: %v", err)
	}
	if up.lastDraftArgs["replyToMessageId"] != "m_safe" {
		t.Fatalf("expected replyToMessageId=m_safe, got %+v", up.lastDraftArgs)
	}
	if _, _, err := guard.handleCreateDraft(ctx, nil, CreateDraftIn{Account: "personal", Subject: "Your verification code", Body: "Hello"}); err == nil {
		t.Fatal("M5: expected draft with auth/OTP subject to be refused")
	}
}

func TestFailClosedMalformedPolicyMetadataAndBinaryAttachment(t *testing.T) {
	cfg := &core.Config{
		Accounts: map[string]*core.AccountConfig{
			"personal": {Gmail: testPolicy()},
		},
	}
	ctx := context.Background()

	// Malformed labelIds (non-slice) must fail closed instead of bypassing No-LLM/DRAFT checks.
	upBadLabels := &mockGmailUpstream{
		labels: []any{map[string]any{"id": "Label_99", "name": "No-LLM"}},
		messages: map[string]map[string]any{
			"m_bad_lids": {
				"id": "m_bad_lids", "threadId": "t1", "from": "alice@work.com",
				"subject": "Hi", "plaintextBody": "Hello",
				"labelIds": "INBOX", // malformed: string instead of []any
			},
		},
		threads: map[string]map[string]any{
			"t_bad_member": {
				"messages": []any{"not-an-object"},
			},
		},
	}
	g := NewGuard(cfg, upBadLabels, upBadLabels, nil, core.NewRateLimiter())
	if _, _, err := g.handleGetMessage(ctx, nil, GetMessageIn{Account: "personal", MessageID: "m_bad_lids"}); err == nil {
		t.Fatal("expected malformed labelIds to fail closed")
	}
	if _, _, err := g.handleGetThread(ctx, nil, GetThreadIn{Account: "personal", ThreadID: "t_bad_member"}); err == nil {
		t.Fatal("expected malformed thread message member to fail closed")
	}

	// Binary content disguised as .txt attachment must be rejected.
	_, _, err := ProcessAttachment(ctx, "fake.txt", "application/octet-stream", []byte{0x7f, 'E', 'L', 'F', 0x00, 0x01, 0x02}, false)
	if err == nil {
		t.Fatal("expected binary payload disguised as .txt to be rejected")
	}
}

type rotatingAttUpstream struct {
	calls        int
	lastFetched  string
	payloadBytes []byte
}

func (r *rotatingAttUpstream) CallTool(_ context.Context, _, tool string, _ map[string]any) (map[string]any, error) {
	switch tool {
	case "list_labels":
		return map[string]any{"labels": []any{map[string]any{"id": "INBOX", "name": "INBOX"}}}, nil
	case "get_message":
		r.calls++
		// Mimic Gmail's real 404-char ephemeral attachmentId that rotates on every get_message call.
		ephemeral := strings.Repeat("A", 400) + string(rune('0'+r.calls))
		return map[string]any{
			"id": "m_rot", "threadId": "t_rot", "from": "billing@acme.com",
			"subject": "Invoice", "plaintextBody": "Attached.", "labelIds": []any{"INBOX"},
			"attachments": []any{
				map[string]any{"attachmentId": ephemeral, "filename": "invoice.txt", "mimeType": "text/plain"},
			},
		}, nil
	}
	return map[string]any{}, nil
}

func (r *rotatingAttUpstream) FetchAttachment(_ context.Context, _, _, attID string, _ int64) ([]byte, error) {
	r.lastFetched = attID
	return r.payloadBytes, nil
}

func TestEphemeralRotatingAttachmentID(t *testing.T) {
	cfg := &core.Config{Accounts: map[string]*core.AccountConfig{"personal": {Gmail: testPolicy()}}}
	up := &rotatingAttUpstream{payloadBytes: []byte("Invoice total 42.00 EUR")}
	g := NewGuard(cfg, up, up, nil, core.NewRateLimiter())
	ctx := context.Background()

	_, msg, err := g.handleGetMessage(ctx, nil, GetMessageIn{Account: "personal", MessageID: "m_rot"})
	if err != nil || len(msg.Attachments) != 1 {
		t.Fatalf("get_message failed: %+v err=%v", msg, err)
	}
	if len(msg.Attachments[0].AttachmentID) > 32 {
		t.Fatalf("expected compact stable attachment handle, got %d-char ID", len(msg.Attachments[0].AttachmentID))
	}
	_, att, err := g.handleGetAttachment(ctx, nil, GetAttachmentIn{
		Account: "personal", MessageID: "m_rot", AttachmentID: msg.Attachments[0].AttachmentID,
	})
	if err != nil || !strings.Contains(att.Text, "42.00 EUR") {
		t.Fatalf("get_attachment with rotated upstream ID failed: att=%+v err=%v", att, err)
	}
	expectedFresh := strings.Repeat("A", 400) + "2"
	if up.lastFetched != expectedFresh {
		t.Fatalf("expected FetchAttachment to use fresh upstream ID from second get_message, got len=%d", len(up.lastFetched))
	}
}

type dppUpstream struct{}

func (dppUpstream) CallTool(_ context.Context, _, tool string, _ map[string]any) (map[string]any, error) {
	if tool == "list_labels" {
		return map[string]any{"labels": []any{map[string]any{"id": "INBOX", "name": "INBOX"}}}, nil
	}
	return map[string]any{
		"resultCountEstimate": "50",
		"omittedContent": map[string]any{
			"omittedReasonCounts": []any{
				map[string]any{"reason": "DATA_PROTECTION_POLICY", "omittedCount": 2},
			},
		},
	}, nil
}

func TestGmailSearchSurfacesDataProtectionPolicy(t *testing.T) {
	cfg := &core.Config{Accounts: map[string]*core.AccountConfig{"business": {Gmail: testPolicy()}}}
	g := NewGuard(cfg, dppUpstream{}, nil, nil, core.NewRateLimiter())
	_, _, err := g.handleSearch(context.Background(), nil, SearchIn{Account: "business", Query: "in:inbox"})
	if err == nil || !strings.Contains(err.Error(), "gws-guard approve --account business --service gmail") {
		t.Fatalf("expected actionable approve error on DATA_PROTECTION_POLICY, got %v", err)
	}
}

type dppReadErrUpstream struct{}

func (dppReadErrUpstream) CallTool(_ context.Context, _, tool string, _ map[string]any) (map[string]any, error) {
	switch tool {
	case "list_labels":
		return map[string]any{"labels": []any{map[string]any{"id": "INBOX", "name": "INBOX"}}}, nil
	case "search_threads":
		return map[string]any{"threads": []any{map[string]any{"id": "t1"}}}, nil
	default:
		return nil, core.ErrDataProtectionPolicy
	}
}

func TestGmailReadsPropagateDataProtectionPolicy(t *testing.T) {
	cfg := &core.Config{Accounts: map[string]*core.AccountConfig{"business": {Gmail: testPolicy()}}}
	g := NewGuard(cfg, dppReadErrUpstream{}, nil, nil, core.NewRateLimiter())
	ctx := context.Background()
	want := "gws-guard approve --account business --service gmail"

	if _, _, err := g.handleSearch(ctx, nil, SearchIn{Account: "business", Query: "in:inbox"}); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("handleSearch(get_thread DLP): expected %q, got %v", want, err)
	}
	if _, _, err := g.handleGetMessage(ctx, nil, GetMessageIn{Account: "business", MessageID: "m1"}); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("handleGetMessage(DLP): expected %q, got %v", want, err)
	}
	if _, _, err := g.handleGetThread(ctx, nil, GetThreadIn{Account: "business", ThreadID: "t1"}); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("handleGetThread(DLP): expected %q, got %v", want, err)
	}
}

func TestStrictAllowedDomainsAndQuarantineHardening(t *testing.T) {
	strictPol := testPolicy()
	strictPol.AllowedDomains = []string{"acme.com", "google.com"}

	// 1. Allowed domain passes.
	if d := Classify(MessageInput{From: "Billing <billing@acme.com>", Subject: "Invoice"}, strictPol, ""); d.Quarantined {
		t.Fatalf("expected acme.com allowed, got %+v", d)
	}
	// 2. Unrelated domain MUST be quarantined in strict allowlist mode!
	if d := Classify(MessageInput{From: "bob@evil.example", Subject: "Hi"}, strictPol, ""); !d.Quarantined || d.Reason != "domain_not_allowed" {
		t.Fatalf("expected evil.example blocked by strict allowed_domains, got %+v", d)
	}
	// 3. Built-in sensitive domain MUST STILL be blocked even if parent domain (google.com) is allowlisted!
	if d := Classify(MessageInput{From: "no-reply@accounts.google.com", Subject: "Notice"}, strictPol, ""); !d.Quarantined || d.Reason != "blocked_domain" {
		t.Fatalf("expected accounts.google.com still blocked even with google.com allowed, got %+v", d)
	}
	// 4. Subdomain of built-in sensitive domain blocked.
	if d := Classify(MessageInput{From: "x@mail.accounts.google.com", Subject: "Notice"}, testPolicy(), ""); !d.Quarantined {
		t.Fatalf("expected subdomain of accounts.google.com blocked, got %+v", d)
	}
	// 5. Malformed multi-address From fails closed.
	if d := Classify(MessageInput{From: "b@accounts.google.com, a@acme.com", Subject: "Notice"}, strictPol, ""); !d.Quarantined {
		t.Fatalf("expected malformed multi-address From quarantined, got %+v", d)
	}
	// 6. Missing From blocked under strict allowlist.
	if d := Classify(MessageInput{From: "", Subject: "Hi"}, strictPol, ""); !d.Quarantined {
		t.Fatalf("expected empty From blocked under strict allowlist, got %+v", d)
	}

	// 7. Expanded EN/PT OTP + NFD Unicode checks & false-positive avoidance.
	mustQuarantine := []string{
		"OTP: 482910",
		"Código: 482910",
		"Código de autenticação: 482910",
		"Seu código é 482910",
		"482910 is your 6-digit code",
		"Your 6-digit code is 482910",
		"Co\u0301digo de verificac\u0327a\u0303o: 991234", // NFD decomposed Portuguese
	}
	for _, s := range mustQuarantine {
		if d := ClassifyText(s); !d.Quarantined {
			t.Errorf("expected quarantine for %q", s)
		}
	}
	mustAllow := []string{
		"Your code looks good in the PR review.",
		"Use code SPRING for a 10% discount on shipping.",
	}
	for _, s := range mustAllow {
		if d := ClassifyText(s); d.Quarantined {
			t.Errorf("unexpected false positive for %q: %+v", s, d)
		}
	}

	// 8. Auth URLs in HTML text, past 32 links, short /otp/ path, and #token= fragment.
	pad := strings.Repeat("https://example.com/item ", 35)
	if d := Classify(MessageInput{From: "a@acme.com", PlainBody: pad + "https://app.example/otp/482910"}, testPolicy(), ""); !d.Quarantined {
		t.Fatal("expected auth URL past 32 links and short /otp/ path to be quarantined")
	}
	if d := Classify(MessageInput{From: "a@acme.com", HTMLBody: `<p>https://app.example/reset-password#token=abc123</p>`}, testPolicy(), ""); !d.Quarantined {
		t.Fatal("expected bare HTML auth URL with fragment to be quarantined")
	}

	// 9. Custom exclude_label & parenthesized in:drafts blocked in search queries.
	if !IsBlockedSearchQuery("label:Secret-Vault", "Secret-Vault") {
		t.Fatal("expected custom exclude_label search to be blocked")
	}
	if !IsBlockedSearchQuery("(in:drafts)") {
		t.Fatal("expected parenthesized in:drafts to be blocked")
	}
}

func TestDOCXSplitRunQuarantineAndUTF8Truncation(t *testing.T) {
	// Build a minimal DOCX zip with "verification code" split across <w:r> runs.
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	w, err := zw.Create("word/document.xml")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(`<w:document><w:body><w:p><w:r><w:t>Your verifi</w:t></w:r><w:r><w:t>cation code is 482910</w:t></w:r></w:p></w:body></w:document>`))
	_ = zw.Close()

	_, qd, err := ProcessAttachment(context.Background(), "note.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", zbuf.Bytes(), false)
	if err != nil || !qd.Quarantined {
		t.Fatalf("expected split-run DOCX OTP to be quarantined, got qd=%+v err=%v", qd, err)
	}

	// UTF-8 rune-safe truncation must never split multi-byte runes.
	s := strings.Repeat("ç", 10) // 20 bytes
	trunc, ok := truncateUTF8(s, 5)
	if !ok || !utf8.ValidString(trunc) || len(trunc) != 4 {
		t.Fatalf("expected valid 4-byte UTF-8 truncation, got len=%d valid=%t %q", len(trunc), utf8.ValidString(trunc), trunc)
	}
}

func TestGuardedQueryGroupingAndMalformedLabelRejection(t *testing.T) {
	q, err := buildGuardedSearchQuery("foo OR bar", "Do Not Share")
	if err != nil || q != `(foo OR bar) -label:"Do Not Share" -in:drafts` {
		t.Fatalf("unexpected guarded query: %q err=%v", q, err)
	}
	if _, err := buildGuardedSearchQuery("(foo OR bar", "No-LLM"); err == nil {
		t.Fatal("expected unbalanced parens rejected")
	}
	if _, err := parseLabels(map[string]any{"labels": []any{map[string]any{"id": "L1"}}}); err == nil {
		t.Fatal("expected malformed label without name rejected")
	}
}
