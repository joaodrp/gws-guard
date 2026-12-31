package gmail

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg"
	"image/png"
	"io"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/joaodrp/gws-guard/internal/core"
)

// AttachmentMeta is safe metadata returned alongside a non-quarantined message.
type AttachmentMeta struct {
	AttachmentID string `json:"attachment_id"`
	UpstreamID   string `json:"-"` // Fresh upstream Gmail attachmentId (ephemeral across get_message calls)
	Filename     string `json:"filename"`
	MimeType     string `json:"mime_type"`
	Size         int64  `json:"size,omitempty"`
	Allowed      bool   `json:"allowed"`
}

// AttachmentContent is the sanitized attachment payload returned by gmail_get_attachment.
type AttachmentContent struct {
	Filename  string `json:"filename"`
	MimeType  string `json:"mime_type"`
	Kind      string `json:"kind"` // "text" or "image_base64"
	Text      string `json:"text,omitempty"`
	ImageB64  string `json:"image_base64,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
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
}

const (
	maxExtractedTextChars = 64 * 1024
	maxImageDimension     = 4096
	extractTimeout        = 15 * time.Second
)

// extractSem bounds concurrent PDF/Office extractions (M4).
var extractSem = make(chan struct{}, 4)

// IsAllowedAttachment checks filename extension, MIME type, and image policy.
func IsAllowedAttachment(filename, mimeType string, allowImages bool) (string, bool) {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(filename)))
	kind, ok := allowedExtKind[ext]
	if !ok {
		return "", false
	}
	if kind == "image" && !allowImages {
		return "", false
	}
	mt := strings.ToLower(strings.TrimSpace(strings.Split(mimeType, ";")[0]))
	if mt != "" && !isCompatibleMIME(kind, mt) {
		return "", false
	}
	return kind, true
}

func isCompatibleMIME(kind, mt string) bool {
	if strings.Contains(mt, "html") || strings.Contains(mt, "javascript") || strings.Contains(mt, "x-sh") || strings.Contains(mt, "executable") || strings.Contains(mt, "svg") {
		return false
	}
	switch kind {
	case "text":
		return strings.HasPrefix(mt, "text/") || mt == "application/json" || mt == "application/csv" || mt == "application/octet-stream"
	case "pdf":
		return mt == "application/pdf" || mt == "application/octet-stream"
	case "docx":
		return mt == "application/vnd.openxmlformats-officedocument.wordprocessingml.document" || mt == "application/zip" || mt == "application/octet-stream"
	case "xlsx":
		return mt == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" || mt == "application/zip" || mt == "application/octet-stream"
	case "image":
		return mt == "image/png" || mt == "image/jpeg" || mt == "image/jpg"
	default:
		return false
	}
}

// ProcessAttachment extracts and sanitizes attachment content in memory.
// For documents, runs Layer 1 quarantine + Layer 2 sanitization on extracted text.
// For images (only when explicitly enabled), sniffs magic bytes, decodes, bounds dimensions, and re-encodes as PNG.
func ProcessAttachment(ctx context.Context, filename, mimeType string, raw []byte, allowImages bool) (*AttachmentContent, QuarantineDecision, error) {
	kind, ok := IsAllowedAttachment(filename, mimeType, allowImages)
	if !ok {
		return nil, QuarantineDecision{}, fmt.Errorf("attachment type not allowed: %s (%s)", filename, mimeType)
	}

	select {
	case extractSem <- struct{}{}:
		defer func() { <-extractSem }()
	case <-ctx.Done():
		return nil, QuarantineDecision{}, ctx.Err()
	}

	if kind == "image" {
		reencoded, err := sanitizeImage(raw)
		if err != nil {
			return nil, QuarantineDecision{}, err
		}
		return &AttachmentContent{
			Filename: filename,
			MimeType: "image/png",
			Kind:     "image_base64",
			ImageB64: base64.StdEncoding.EncodeToString(reencoded),
		}, QuarantineDecision{}, nil
	}

	var extracted string
	var err error
	switch kind {
	case "text":
		if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
			return nil, QuarantineDecision{}, errors.New("text attachment contains binary or non-UTF-8 content")
		}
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

func sanitizeImage(raw []byte) ([]byte, error) {
	detected := http.DetectContentType(raw)
	if detected != "image/png" && detected != "image/jpeg" {
		return nil, fmt.Errorf("image content sniff failed: %s", detected)
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid image header: %w", err)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxImageDimension || cfg.Height > maxImageDimension {
		return nil, errors.New("image dimensions out of safe bounds")
	}
	img, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("decode image: %w", err)
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, fmt.Errorf("re-encode image: %w", err)
	}
	return buf.Bytes(), nil
}

func extractPDFText(ctx context.Context, raw []byte) (string, error) {
	bin, err := exec.LookPath("pdftotext")
	if err != nil {
		return "", errors.New("pdftotext not installed; cannot extract PDF attachment text")
	}
	tctx, cancel := context.WithTimeout(ctx, extractTimeout)
	defer cancel()
	cmd := exec.CommandContext(tctx, bin, "-enc", "UTF-8", "-", "-")
	cmd.Stdin = bytes.NewReader(raw)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	// M4: Cap stdout read to prevent memory blowup on adversarial PDFs.
	const pdfCap = maxExtractedTextChars * 2
	data, readErr := io.ReadAll(io.LimitReader(stdout, pdfCap))
	_ = stdout.Close()
	waitErr := cmd.Wait()
	if readErr != nil {
		return "", readErr
	}
	// Only tolerate exit error when we hit the output cap and closed the pipe early.
	if waitErr != nil && len(data) < pdfCap {
		return "", fmt.Errorf("pdftotext failed: %w", waitErr)
	}
	return string(data), nil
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
