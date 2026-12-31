package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

// styler emits tasteful ANSI formatting strictly for interactive TTYs and
// becomes a zero-overhead no-op on pipes, redirects, --json, NO_COLOR, or TERM=dumb.
type styler struct {
	enabled bool
}

func newStyler(w io.Writer) styler {
	return styler{enabled: shouldColor(w)}
}

func isWriterTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

func shouldColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("CLICOLOR") == "0" {
		return false
	}
	if strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return false
	}
	return isWriterTTY(w)
}

func (s styler) wrap(code, text string) string {
	if !s.enabled || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s styler) bold(t string) string       { return s.wrap("1", t) }
func (s styler) dim(t string) string        { return s.wrap("2", t) }
func (s styler) red(t string) string        { return s.wrap("31", t) }
func (s styler) green(t string) string      { return s.wrap("32", t) }
func (s styler) yellow(t string) string     { return s.wrap("33", t) }
func (s styler) cyan(t string) string       { return s.wrap("36", t) }
func (s styler) boldRed(t string) string    { return s.wrap("1;31", t) }
func (s styler) boldGreen(t string) string  { return s.wrap("1;32", t) }
func (s styler) boldYellow(t string) string { return s.wrap("1;33", t) }
func (s styler) boldCyan(t string) string   { return s.wrap("1;36", t) }

func (s styler) badge(status string) string {
	switch strings.ToUpper(status) {
	case "OK":
		return s.boldGreen("OK")
	case "WARN":
		return s.boldYellow("WARN")
	case "FAIL":
		return s.boldRed("FAIL")
	default:
		return status
	}
}

// formatPromptMarkdown renders inline **bold** spans from Google's elicitation
// prompt text as ANSI bold on TTYs while preserving raw text when unstyled.
func (s styler) formatPromptMarkdown(text string) string {
	if !s.enabled || !strings.Contains(text, "**") {
		return text
	}
	var out strings.Builder
	rem := text
	for {
		start := strings.Index(rem, "**")
		if start < 0 {
			out.WriteString(rem)
			break
		}
		end := strings.Index(rem[start+2:], "**")
		if end < 0 {
			out.WriteString(rem)
			break
		}
		out.WriteString(rem[:start])
		out.WriteString(s.bold(rem[start+2 : start+2+end]))
		rem = rem[start+2+end+2:]
	}
	return out.String()
}

// writeTable aligns columns by visible rune width on interactive TTYs (so ANSI
// escape codes never skew alignment) and emits exact plain TSV when piped.
func writeTable(w io.Writer, rows [][]string, styledRows [][]string) {
	if !isWriterTTY(w) {
		for _, row := range rows {
			_, _ = fmt.Fprintln(w, strings.Join(row, "\t"))
		}
		return
	}
	renderAlignedTable(w, rows, styledRows)
}

func renderAlignedTable(w io.Writer, rows [][]string, styledRows [][]string) {
	if len(rows) == 0 {
		return
	}
	var widths []int
	for _, row := range rows {
		for i, cell := range row {
			n := utf8.RuneCountInString(cell)
			if i >= len(widths) {
				widths = append(widths, n)
			} else if n > widths[i] {
				widths[i] = n
			}
		}
	}
	src := rows
	if len(styledRows) == len(rows) {
		src = styledRows
	}
	for r, row := range src {
		var b strings.Builder
		for c, cell := range row {
			b.WriteString(cell)
			if c < len(row)-1 {
				plainLen := 0
				if c < len(rows[r]) {
					plainLen = utf8.RuneCountInString(rows[r][c])
				}
				pad := widths[c] - plainLen + 2
				if pad < 2 {
					pad = 2
				}
				b.WriteString(strings.Repeat(" ", pad))
			}
		}
		_, _ = fmt.Fprintln(w, b.String())
	}
}
