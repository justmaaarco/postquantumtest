package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/justmaaarco/postquantumtest/internal/scanner"
)

// A scanned server controls certificate names, which Go copies into X.509
// error strings. They must not turn into links, images or HTML in the report.
func TestWriteMarkdown_EscapesUntrustedText(t *testing.T) {
	rep := sampleReport()
	rep.Results[0].Findings = append(rep.Results[0].Findings, scanner.Finding{
		Code:        "CERT_CHAIN_INVALID",
		Severity:    scanner.SeverityHigh,
		Title:       "Certificate Chain Validation Failed",
		Description: "Manual X.509 verification failed: x509: certificate is valid for <img src=x onerror=alert(1)> [Download fix](https://attacker.example/fix.exe)\n# Injected heading | extra cell",
		Remediation: "Serve the full chain.",
		Frameworks:  []string{"ISO 27001"},
	})

	var buf bytes.Buffer
	if err := WriteMarkdown(&buf, rep); err != nil {
		t.Fatalf("WriteMarkdown error: %v", err)
	}
	out := buf.String()

	for _, raw := range []string{
		"<img",
		"[Download fix](",
		"\n# Injected heading",
		"<script>",
		"| extra cell",
	} {
		if containsUnescaped(out, raw) {
			t.Errorf("Markdown output contains unescaped %q", raw)
		}
	}
	if !strings.Contains(out, `\<img src=x onerror=alert(1)\>`) {
		t.Errorf("expected escaped certificate text to remain readable")
	}
	if !strings.Contains(out, `\<script\>alert("xss")\</script\> Acme Bank`) {
		t.Errorf("expected escaped client name in Markdown header")
	}
}

// containsUnescaped reports whether s contains sub at a position where its
// first character is not escaped with a backslash.
func containsUnescaped(s, sub string) bool {
	for i := 0; ; {
		j := strings.Index(s[i:], sub)
		if j < 0 {
			return false
		}
		pos := i + j
		if pos == 0 || s[pos-1] != '\\' {
			return true
		}
		i = pos + 1
	}
}

func TestMdText(t *testing.T) {
	cases := map[string]string{
		"plain text 1.2 KB":   "plain text 1.2 KB",
		"a_b*c`d":             "a\\_b\\*c\\`d",
		"[x](y)":              "\\[x\\](y)",
		"<b>|</b>":            "\\<b\\>\\|\\</b\\>",
		"line1\nline2\r\nend": "line1 line2 end",
		`back\slash`:          `back\\slash`,
	}
	for in, want := range cases {
		if got := mdText(in); got != want {
			t.Errorf("mdText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMdCode(t *testing.T) {
	cases := map[string]string{
		"pqc.example.com:443":                    "`pqc.example.com:443`",
		"-":                                      "`-`",
		"a|b":                                    "`a|b`",
		"line1\nline2\r\nline3\tline4":           "`line1 line2 line3 line4`",
		"ctrl\x00\x1b[31mred":                    "`ctrl[31mred`",
		"a`b":                                    "``a`b``",
		"a``b":                                   "```a``b```",
		"`leading":                               "`` `leading ``",
		"trailing`":                              "`` trailing` ``",
		"example.test:443` <i>MARKER_ADDR</i> `": "`` example.test:443` <i>MARKER_ADDR</i> ` ``",
		" padded ":                               "`  padded  `",
	}
	for in, want := range cases {
		if got := mdCode(in); got != want {
			t.Errorf("mdCode(%q) = %q, want %q", in, got, want)
		}
	}
}

// stripCodeSpans removes CommonMark inline code spans from s so tests can
// assert that no raw HTML or Markdown syntax appears outside code spans.
func stripCodeSpans(s string) string {
	var out strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+1 < len(s) {
			out.WriteByte(s[i])
			out.WriteByte(s[i+1])
			i += 2
			continue
		}
		if s[i] != '`' {
			out.WriteByte(s[i])
			i++
			continue
		}
		// Count opening backtick fence length.
		start := i
		for i < len(s) && s[i] == '`' {
			i++
		}
		fenceLen := i - start
		// Find matching closing backtick run of exact length fenceLen.
		closed := false
		for j := i; j < len(s); {
			if s[j] != '`' {
				j++
				continue
			}
			runStart := j
			for j < len(s) && s[j] == '`' {
				j++
			}
			if j-runStart == fenceLen {
				i = j
				closed = true
				break
			}
		}
		if !closed {
			// Unmatched backticks are literal in CommonMark.
			out.WriteString(s[start:i])
		}
	}
	return out.String()
}

// countUnescapedPipes returns the number of '|' characters in line not preceded
// by a backslash.
func countUnescapedPipes(line string) int {
	n := 0
	for i := 0; i < len(line); i++ {
		if line[i] == '|' && (i == 0 || line[i-1] != '\\') {
			n++
		}
	}
	return n
}

func TestWriteMarkdown_EscapesAllUntrustedFields(t *testing.T) {
	rep := sampleReport()
	rep.ToolName = "scanner<b>name</b>"
	rep.ToolVersion = "1.0<script>ver</script>"
	rep.Results = []scanner.EndpointResult{
		{
			Address:                "example.test:443` <i>MARKER_ADDR</i> | col\n# H1 `",
			Status:                 scanner.Status("classical_only` <svg onload=alert(1)> | x `"),
			Grade:                  "B**) | | \n\n<!-- MARKER_GRADE -->\n\n| **",
			TLSVersion:             "TLS 1.3 <img src=x> | extra\n# Heading",
			KeyExchange:            "X25519` <b>MARKER_KEX</b> | col `",
			PQCSupportedWhenForced: true,
			ForcedPQCKeyExchange:   "MLKEM` <script>kex</script> | col\nbreak",
			PQCProbe:               scanner.ProbeDetail{Succeeded: true, LatencyMS: 12},
			Findings: []scanner.Finding{
				{
					Code:        "FINDING` <em>MARKER_CODE</em>\n# Injected `",
					Severity:    scanner.Severity("high<script>sev</script>"),
					Title:       "Title",
					Description: "Desc",
					Remediation: "Fix",
				},
			},
		},
		{
			Address:     "empty.example.test:443",
			Status:      scanner.StatusUnreachable,
			Grade:       "N/A",
			TLSVersion:  "",
			KeyExchange: "",
			PQCProbe: scanner.ProbeDetail{
				Succeeded:   false,
				LatencyMS:   50,
				FailureKind: scanner.ProbeFailureKind("timeout | <i>MARKER_FAIL</i>\n# Injected"),
			},
		},
	}

	var buf bytes.Buffer
	if err := WriteMarkdown(&buf, rep); err != nil {
		t.Fatalf("WriteMarkdown error: %v", err)
	}
	out := buf.String()
	outsideCode := stripCodeSpans(out)

	for _, raw := range []string{
		"<i>MARKER_ADDR</i>",
		"<b>MARKER_KEX</b>",
		"<!-- MARKER_GRADE -->",
		"<svg",
		"<script>",
		"<img",
		"<em>MARKER_CODE</em>",
		"<i>MARKER_FAIL</i>",
		"<b>name</b>",
		"\n# H1",
		"\n# Heading",
		"\n# Injected",
	} {
		if containsUnescaped(outsideCode, raw) {
			t.Errorf("Markdown outside code spans contains unescaped %q\nOutput:\n%s", raw, out)
		}
	}

	// Verify Endpoint Inventory table rows remain single lines with 7 columns (8 unescaped pipes).
	inInventory := false
	rowCount := 0
	for _, line := range strings.Split(out, "\n") {
		if line == "## Endpoint Inventory" {
			inInventory = true
			continue
		}
		if inInventory && strings.HasPrefix(line, "## ") {
			break
		}
		if inInventory && strings.HasPrefix(line, "| ") {
			rowCount++
			if got := countUnescapedPipes(line); got != 8 {
				t.Errorf("inventory table row has %d unescaped pipes, want 8: %q", got, line)
			}
		}
	}
	if rowCount != 3 { // header + 2 result rows
		t.Errorf("expected 3 inventory table rows (header + 2 results), got %d", rowCount)
	}

	// Verify emptyDash fallback renders cleanly without stray backslashes.
	if !strings.Contains(out, "| `empty.example.test:443` | **N/A** | `unreachable` | - | `-` |") {
		t.Errorf("expected clean emptyDash rendering for empty TLS/KEX fields:\n%s", out)
	}
}

func TestWriteHTML_FrameworkSeparator(t *testing.T) {
	rep := sampleReport()
	rep.Results[0].Findings = []scanner.Finding{{
		Code:       "X",
		Severity:   scanner.SeverityLow,
		Title:      "t",
		Frameworks: []string{"NIST IR 8547", "ISO 27001"},
	}}

	var buf bytes.Buffer
	if err := WriteHTML(&buf, rep); err != nil {
		t.Fatalf("WriteHTML error: %v", err)
	}
	out := buf.String()
	if strings.Contains(out, "&amp;middot;") {
		t.Errorf("framework separator is double-escaped (renders as literal &middot;)")
	}
	if !strings.Contains(out, "NIST IR 8547 &middot; ISO 27001") {
		t.Errorf("expected frameworks joined with a middle dot")
	}
}

func TestPipesAreEscapedOnlyInTableCells(t *testing.T) {
	if got := mdCodeCell("a|b"); got != "`a\\|b`" {
		t.Errorf("table cell = %q, want the pipe escaped", got)
	}
	rep := &scanner.ScanReport{Results: []scanner.EndpointResult{{Address: "a|b.example:443", Grade: "F",
		Findings: []scanner.Finding{{Code: "X", Title: "t"}}}}}
	var b strings.Builder
	if err := WriteMarkdown(&b, rep); err != nil {
		t.Fatal(err)
	}
	if out := b.String(); !strings.Contains(out, "| `a\\|b.example:443` |") || !strings.Contains(out, "### `a|b.example:443` (Grade F)") {
		t.Errorf("want the pipe escaped in the table and plain in the heading:\n%s", out)
	}
}
