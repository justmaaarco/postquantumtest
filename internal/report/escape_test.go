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
