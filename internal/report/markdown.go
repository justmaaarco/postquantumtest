package report

import (
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/justmaaarco/postquantumtest/internal/scanner"
)

// WriteMarkdown renders an executive Post-Quantum Readiness Assessment in Markdown.
func WriteMarkdown(w io.Writer, rep *scanner.ScanReport) error {
	title := rep.ReportTitle
	if title == "" {
		title = "Post-Quantum Cryptography (PQC) & TLS Readiness Assessment"
	}

	fmt.Fprintf(w, "# %s\n\n", mdText(title))
	if rep.ClientName != "" {
		fmt.Fprintf(w, "**Client:** %s  \n", mdText(rep.ClientName))
	}
	if rep.AuthorName != "" {
		fmt.Fprintf(w, "**Prepared by:** %s  \n", mdText(rep.AuthorName))
	}
	fmt.Fprintf(w, "**Assessment Date:** %s UTC  \n", rep.CompletedAt.UTC().Format("2006-01-02 15:04"))
	if rep.Vantage != "" {
		fmt.Fprintf(w, "**Vantage:** %s  \n", mdText(rep.Vantage))
	}
	if rep.MethodologyVersion != "" || rep.GoVersion != "" {
		var metaParts []string
		if rep.MethodologyVersion != "" {
			metaParts = append(metaParts, "Methodology v"+mdText(rep.MethodologyVersion))
		}
		if rep.GoVersion != "" {
			metaParts = append(metaParts, mdText(rep.GoVersion))
		}
		fmt.Fprintf(w, "**Environment:** %s  \n", strings.Join(metaParts, " · "))
	}
	fmt.Fprintf(w, "**Scanner:** %s %s ([postquantumtest.io](https://postquantumtest.io))\n\n", mdText(rep.ToolName), mdText(rep.ToolVersion))

	s := rep.Summary
	fmt.Fprintf(w, "## Executive Summary\n\n")
	fmt.Fprintf(w, "| Metric | Value |\n|---|---|\n")
	fmt.Fprintf(w, "| **Overall Readiness Score** | **%d / 100** |\n", s.OverallReadinessScore)
	fmt.Fprintf(w, "| **Targets Scanned / Reachable** | %d / %d (Unreachable: %d) |\n", s.TotalTargets, s.Reachable, s.Unreachable)
	fmt.Fprintf(w, "| **PQC Ready (Hybrid ML-KEM Default)** | %d / %d (%.1f%%) |\n", s.PQCReady, s.Reachable, s.PQCReadinessPct)
	fmt.Fprintf(w, "| **PQC Supported Only When Forced** | %d |\n", s.PQCForced)
	fmt.Fprintf(w, "| **Classical Only (HNDL Exposed)** | %d |\n", s.ClassicalOnly)
	fmt.Fprintf(w, "| **Legacy TLS (<= TLS 1.2)** | %d |\n", s.LegacyTLS)
	fmt.Fprintf(w, "| **Mixed offer failed, fallback succeeded** | %d (%d timeout, %d TCP RST/EOF, %d clean TLS alert) |\n",
		s.HybridIntolerant, s.MiddleboxTimeouts, s.MiddleboxResets, s.CleanTLSAlerts)
	fmt.Fprintf(w, "| **Certificate Issues** | %d expired, %d expiring <=30d, %d invalid chain |\n\n",
		s.ExpiredCerts, s.ExpiringSoonCerts, s.InvalidCertChains)

	fmt.Fprintf(w, "## Endpoint Inventory\n\n")
	fmt.Fprintf(w, "| Endpoint | Grade | Status | TLS | Key Exchange | Hybrid Probe | Certificate |\n")
	fmt.Fprintf(w, "|---|---|---|---|---|---|---|\n")
	for _, r := range rep.Results {
		target := r.Address
		if target == "" {
			target = r.Input
		}
		fmt.Fprintf(w, "| %s | **%s** | %s | %s | %s | %s | %s |\n",
			mdCodeCell(target),
			mdText(r.Grade),
			mdCodeCell(string(r.Status)),
			mdText(emptyDash(r.TLSVersion)),
			mdCodeCell(emptyDash(r.KeyExchange)),
			mdText(formatProbeSummary(r)),
			mdText(formatCertSummary(r.Certificate)),
		)
	}
	fmt.Fprintln(w)

	fmt.Fprintf(w, "## Priority Findings & Remediation\n\n")
	hasFindings := false
	for _, r := range rep.Results {
		if len(r.Findings) == 0 {
			continue
		}
		hasFindings = true
		fmt.Fprintf(w, "### %s (Grade %s)\n\n", mdCode(r.Address), mdText(r.Grade))
		for _, f := range r.Findings {
			fw := ""
			if len(f.Frameworks) > 0 {
				fw = fmt.Sprintf(" _(Compliance: %s)_", mdText(strings.Join(f.Frameworks, ", ")))
			}
			fmt.Fprintf(w, "- **[%s] %s** (%s)%s  \n  %s  \n  **Remediation:** %s\n",
				mdText(strings.ToUpper(string(f.Severity))),
				mdText(f.Title),
				mdCode(f.Code),
				fw,
				mdText(f.Description),
				mdText(f.Remediation),
			)
		}
		fmt.Fprintln(w)
	}
	if !hasFindings {
		fmt.Fprintf(w, "No critical or high-priority cryptographic findings were detected across reachable endpoints.\n\n")
	}

	fmt.Fprintf(w, "## Recommended 30 / 60 / 90-Day Roadmap\n\n")
	fmt.Fprintf(w, "1. **Immediate (0-30 days):** Resolve any expired or invalid certificates, disable TLS 1.0/1.1, and investigate observed handshake failures before assigning a cause.\n")
	fmt.Fprintf(w, "2. **Short-term (30-60 days):** Upgrade TLS 1.2-only endpoints to TLS 1.3 and enable hybrid Post-Quantum key exchange (`X25519MLKEM768`) on public ingress, CDNs, and API gateways to mitigate Harvest-Now-Decrypt-Later (HNDL) risk.\n")
	fmt.Fprintf(w, "3. **Ongoing (60-90+ days):** Maintain a living CycloneDX Cryptographic Bill of Materials (CBOM) aligned with NIST IR 8547, NIST SP 800-52r2, CNSA 2.0, and RFC 10024, and monitor endpoints for regressions.\n")

	return nil
}

// mdCode renders untrusted text as a CommonMark/GFM-safe inline code span.
// Newlines and tabs are flattened to spaces, other control characters are
// stripped, and the backtick fence is chosen to be longer than any backtick run in the content (with space padding when
// the content begins or ends with a backtick, per CommonMark).
func mdCode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	prevCR := false
	for _, r := range s {
		switch {
		case r == '\r':
			b.WriteByte(' ')
			prevCR = true
		case r == '\n':
			if !prevCR {
				b.WriteByte(' ')
			}
			prevCR = false
		case r == '\t':
			b.WriteByte(' ')
			prevCR = false
		case unicode.IsControl(r):
			prevCR = false
		default:
			b.WriteRune(r)
			prevCR = false
		}
	}
	clean := b.String()

	maxRun, curRun := 0, 0
	for i := 0; i < len(clean); i++ {
		if clean[i] == '`' {
			curRun++
			if curRun > maxRun {
				maxRun = curRun
			}
		} else {
			curRun = 0
		}
	}
	fence := strings.Repeat("`", maxRun+1)
	if strings.HasPrefix(clean, "`") || strings.HasSuffix(clean, "`") ||
		(strings.HasPrefix(clean, " ") && strings.HasSuffix(clean, " ") && strings.Trim(clean, " ") != "") {
		return fence + " " + clean + " " + fence
	}
	return fence + clean + fence
}

// mdCodeCell is mdCode for a GFM table cell, where a pipe must be escaped even
// inside a code span. Anywhere else the backslash would show.
func mdCodeCell(s string) string {
	return strings.ReplaceAll(mdCode(s), "|", `\|`)
}

// mdInlineEscaper neutralizes Markdown and inline HTML in text that can come
// from scanned servers (for example certificate names inside X.509 errors) or
// from the command line, so it cannot add links, images, HTML or table cells
// to a client report. Newlines are flattened so text cannot start new blocks.
var mdInlineEscaper = strings.NewReplacer(
	`\`, `\\`,
	"`", "\\`",
	"*", `\*`,
	"_", `\_`,
	"[", `\[`,
	"]", `\]`,
	"<", `\<`,
	">", `\>`,
	"|", `\|`,
	"~", `\~`,
	"\r\n", " ",
	"\r", " ",
	"\n", " ",
)

// mdText escapes untrusted text for use inside a Markdown paragraph or table cell.
func mdText(s string) string {
	return mdInlineEscaper.Replace(s)
}
