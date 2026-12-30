package gmail

import (
	"archive/zip"
	"bytes"
	"context"
	"strings"
	"testing"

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
		{"PT OTP", MessageInput{From: "noreply@app.pt", Subject: "Código de verificação", PlainBody: "O seu código de verificação é 918273."}},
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

	lastDraftArgs map[string]any
	attFetchCalls int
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
		return m.threads[args["threadId"].(string)], nil
	case "get_message":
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

func TestGuardEndToEndSecurity(t *testing.T) {
	cfg := &core.Config{
		Accounts: map[string]*core.AccountConfig{
			"personal": {Gmail: testPolicy()},
		},
	}
	up := &mockGmailUpstream{
		labels: []any{
			map[string]any{"id": "INBOX", "name": "INBOX"},
			map[string]any{"id": "Label_99", "name": "No-LLM"},
		},
		messages: map[string]map[string]any{
			"m_safe": {
				"id": "m_safe", "threadId": "t_safe", "from": "Alice <alice@work.com>",
				"subject": "Invoice", "textBody": "See attached invoice.",
				"labelIds": []any{"INBOX"},
				"attachments": []any{
					map[string]any{"attachmentId": "att_docx", "filename": "invoice.docx", "mimeType": "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "size": float64(1024)},
					map[string]any{"attachmentId": "att_codes", "filename": "notes.txt", "mimeType": "text/plain", "size": float64(128)},
					map[string]any{"attachmentId": "att_evil", "filename": "run.sh", "mimeType": "application/x-sh", "size": float64(64)},
				},
			},
			"m_otp": {
				"id": "m_otp", "threadId": "t_otp", "from": "noreply@github.com",
				"subject": "Your verification code", "textBody": "Code: 482910",
				"labelIds": []any{"INBOX"},
				"attachments": []any{
					map[string]any{"attachmentId": "att_secret", "filename": "codes.txt", "mimeType": "text/plain", "size": float64(64)},
				},
			},
			"m_nolm": {
				"id": "m_nolm", "threadId": "t_nolm", "from": "friend@example.com",
				"subject": "Private", "textBody": "Top secret",
				"labelIds": []any{"INBOX", "Label_99"},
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
		},
	}
	up.threads["t_safe"]["messages"] = []any{up.messages["m_safe"]}
	up.threads["t_otp"]["messages"] = []any{up.messages["m_otp"]}

	guard := NewGuard(cfg, up, up, nil, core.NewRateLimiter())
	ctx := context.Background()

	// 1. Search hides OTP thread and returns only safe thread.
	_, searchOut, err := guard.handleSearch(ctx, nil, SearchIn{Account: "personal", Query: "invoice"})
	if err != nil {
		t.Fatalf("search failed: %v", err)
	}
	if len(searchOut.Messages) != 1 || searchOut.Messages[0].MessageID != "m_safe" {
		t.Fatalf("expected only m_safe in search, got %+v", searchOut.Messages)
	}

	// 2. Direct get_message on OTP and No-LLM returns indistinguishable errNotFound.
	_, _, errOTP := guard.handleGetMessage(ctx, nil, GetMessageIn{Account: "personal", MessageID: "m_otp"})
	_, _, errNoLLM := guard.handleGetMessage(ctx, nil, GetMessageIn{Account: "personal", MessageID: "m_nolm"})
	if errOTP == nil || errOTP.Error() != errNotFound || errNoLLM == nil || errNoLLM.Error() != errNotFound {
		t.Fatalf("expected indistinguishable errNotFound, got otp=%v nollm=%v", errOTP, errNoLLM)
	}

	// 3. Safe DOCX attachment extracts cleanly; backup-code TXT is quarantined; .sh is blocked;
	//    attachment on quarantined parent message never even calls FetchAttachment!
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

	// 4. New draft has NO recipients; reply draft derives recipient server-side; sensitive body refused.
	if _, _, err := guard.handleCreateDraft(ctx, nil, CreateDraftIn{Account: "personal", Subject: "Hi", Body: "Hello there"}); err != nil {
		t.Fatalf("new draft failed: %v", err)
	}
	if _, hasTo := up.lastDraftArgs["to"]; hasTo {
		t.Fatalf("new draft must not contain recipients, got %+v", up.lastDraftArgs)
	}
	if _, _, err := guard.handleCreateDraft(ctx, nil, CreateDraftIn{Account: "personal", Subject: "Re: Invoice", Body: "Thanks!", ReplyToMessageID: "m_safe"}); err != nil {
		t.Fatalf("reply draft failed: %v", err)
	}
	if to, _ := up.lastDraftArgs["to"].([]string); len(to) != 1 || to[0] != "alice@work.com" {
		t.Fatalf("expected server-derived recipient alice@work.com, got %+v", up.lastDraftArgs["to"])
	}
	if _, _, err := guard.handleCreateDraft(ctx, nil, CreateDraftIn{Account: "personal", Subject: "Leak", Body: "Your verification code is 482910"}); err == nil {
		t.Fatal("expected draft with OTP content to be refused")
	}
}
