package gmail

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/joaodrp/gws-guard/internal/core"
)

// AttachmentMeta is safe metadata returned alongside a non-quarantined message.
type AttachmentMeta struct {
	AttachmentID string `json:"attachment_id"`
	Filename     string `json:"filename"`
	MimeType     string `json:"mime_type"`
	Size         int64  `json:"size"`
	Allowed      bool   `json:"allowed"`
}

// AttachmentContent is the sanitized attachment payload returned by gmail_get_attachment.
type AttachmentContent struct {
	Filename   string `json:"filename"`
	MimeType   string `json:"mime_type"`
	Kind       string `json:"kind"` // "text" or "image_base64"
	Text       string `json:"text,omitempty"`
	ImageB64   string `json:"image_base64,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
}

var allowedExtKind = map[string]string{
	".txt":  "text",
	".csv":  "text",
	".json": "text",
	".md":   "text",
	".pdf":  "pdf",
	".docx": "docx",
	".xlsx": "xlsx",
	".png":  "image",
	".jpg":  "image",
	".jpeg": "image",
	".webp": "image",
}

// IsAllowedAttachment checks filename extension and MIME type against the safe allowlist.
func IsAllowedAttachment(filename, mimeType string) (string, bool) {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(filename)))
	kind, ok := allowedExtKind[ext]
	if !ok {
		return "", false
	}
	mt := strings.ToLower(strings.TrimSpace(strings.Split(mimeType, ";")[0]))
	// Reject HTML/script/archive MIME types even if disguised with a safe extension.
	if strings.Contains(mt, "html") || strings.Contains(mt, "javascript") || strings.Contains(mt, "x-sh") || strings.Contains(mt, "executable") {
		return "", false
	}
	return kind, true
}

const maxExtractedTextChars = 64 * 1024

// ProcessAttachment extracts and sanitizes attachment content in memory.
// For text/PDF/DOCX/XLSX, runs Layer 1 quarantine + Layer 2 sanitization on extracted text.
func ProcessAttachment(ctx context.Context, filename, mimeType string, raw []byte) (*AttachmentContent, QuarantineDecision, error) {
	kind, ok := IsAllowedAttachment(filename, mimeType)
	if !ok {
		return nil, QuarantineDecision{}, fmt.Errorf("attachment type not allowed: %s (%s)", filename, mimeType)
	}
	if kind == "image" {
		return &AttachmentContent{
			Filename: filename,
			MimeType: mimeType,
			Kind:     "image_base64",
			ImageB64: base64.StdEncoding.EncodeToString(raw),
		}, QuarantineDecision{}, nil
	}

	var extracted string
	var err error
	switch kind {
	case "text":
		extracted = string(raw)
	case "pdf":
		extracted, err = extractPDFText(ctx, raw)
	case "docx":
		extracted, err = extractOOXMLText(raw, "word/document.xml")
	case "xlsx":
		extracted, err = extractOOXMLText(raw, "xl/sharedStrings.xml")
	default:
		return nil, QuarantineDecision{}, errors.New("unsupported attachment kind")
	}
	if err != nil {
		return nil, QuarantineDecision{}, err
	}

	// Run Layer 1 quarantine on extracted attachment text (catches backup-code PDFs!).
	if qd := ClassifyText(extracted); qd.Quarantined {
		return nil, qd, nil
	}

	clean := core.SanitizeText(extracted)
	truncated := false
	if len(clean) > maxExtractedTextChars {
		clean = clean[:maxExtractedTextChars]
		truncated = true
	}
	return &AttachmentContent{
		Filename:  filename,
		MimeType:  mimeType,
		Kind:      "text",
		Text:      clean,
		Truncated: truncated,
	}, QuarantineDecision{}, nil
}

func extractPDFText(ctx context.Context, raw []byte) (string, error) {
	bin, err := exec.LookPath("pdftotext")
	if err != nil {
		return "", errors.New("pdftotext not installed; cannot extract PDF attachment text")
	}
	cmd := exec.CommandContext(ctx, bin, "-enc", "UTF-8", "-", "-")
	cmd.Stdin = bytes.NewReader(raw)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("pdftotext failed: %w", err)
	}
	return out.String(), nil
}

func extractOOXMLText(raw []byte, targetEntry string) (string, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return "", fmt.Errorf("invalid Office document archive: %w", err)
	}
	for _, f := range zr.File {
		if f.Name != targetEntry {
			continue
		}
		if f.UncompressedSize64 > 20*1024*1024 {
			return "", errors.New("Office document XML exceeds safe size limit")
		}
		rc, err := f.Open()
		if err != nil {
			return "", err
		}
		defer rc.Close()
		dec := xml.NewDecoder(io.LimitReader(rc, 20*1024*1024))
		var b strings.Builder
		for {
			tok, err := dec.Token()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return "", err
			}
			if cd, ok := tok.(xml.CharData); ok {
				s := strings.TrimSpace(string(cd))
				if s != "" {
					b.WriteString(s)
					b.WriteByte(' ')
				}
			}
		}
		return b.String(), nil
	}
	return "", fmt.Errorf("entry %s not found in document", targetEntry)
}
