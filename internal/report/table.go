package report

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/justmaaarco/postquantumtest/internal/scanner"
)

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiDim    = "\033[2m"
	ansiRed    = "\033[31m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiCyan   = "\033[36m"
)

// WriteTable writes a concise, consultant-friendly terminal summary table.
func WriteTable(w io.Writer, rep *scanner.ScanReport, useColor bool) error {
	paint := func(code, text string) string {
		if !useColor {
			return text
		}
		return code + text + ansiReset
	}

	title := rep.ReportTitle
	if title == "" {
		title = "Post-Quantum Test (postquantumtest.io) — TLS Readiness Scan"
	}
	fmt.Fprintf(w, "\n%s\n", paint(ansiBold, title))
	if rep.ClientName != "" {
		fmt.Fprintf(w, "Client: %s", rep.ClientName)
		if rep.AuthorName != "" {
			fmt.Fprintf(w, "  |  Prepared by: %s", rep.AuthorName)
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "%s\n\n", paint(ansiDim, fmt.Sprintf("Scanned %d target(s) in %dms", rep.Summary.TotalTargets, rep.DurationMS)))

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TARGET\tGRADE\tSTATUS\tTLS\tKEY EXCHANGE\tPQC PROBE\tCERT")
	fmt.Fprintln(tw, "------\t-----\t------\t---\t------------\t---------\t----")

	for _, r := range rep.Results {
		target := r.Address
		if target == "" {
			target = r.Input
		}
		grade := colorGrade(r.Grade, useColor)
		status := colorStatus(r.Status, useColor)
		tlsVer := emptyDash(r.TLSVersion)
		kex := emptyDash(r.KeyExchange)
		probe := formatProbeSummary(r)
		cert := formatCertSummary(r.Certificate)

		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			target, grade, status, tlsVer, kex, probe, cert)
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	s := rep.Summary
	fmt.Fprintf(w, "\n%s\n", paint(ansiBold, "Summary"))
	fmt.Fprintf(w, "  Reachable:          %d / %d (Unreachable: %d)\n", s.Reachable, s.TotalTargets, s.Unreachable)
	fmt.Fprintf(w, "  PQC Ready (ML-KEM): %d / %d (%.1f%%)  |  PQC When Forced: %d\n", s.PQCReady, s.Reachable, s.PQCReadinessPct, s.PQCForced)
	fmt.Fprintf(w, "  Classical Only:     %d  |  Legacy TLS: %d\n", s.ClassicalOnly, s.LegacyTLS)
	fmt.Fprintf(w, "  Hybrid ClientHello: %d intolerant (%d timeout/blackhole, %d TCP RST/EOF, %d clean TLS alert)\n",
		s.HybridIntolerant, s.MiddleboxTimeouts, s.MiddleboxResets, s.CleanTLSAlerts)
	fmt.Fprintf(w, "  Certificates:       %d expired, %d expiring <=30d, %d invalid chain\n",
		s.ExpiredCerts, s.ExpiringSoonCerts, s.InvalidCertChains)
	fmt.Fprintf(w, "  Overall Score:      %d / 100\n\n", s.OverallReadinessScore)

	return nil
}

func colorGrade(grade string, useColor bool) string {
	if !useColor {
		return grade
	}
	switch grade {
	case "A":
		return ansiGreen + ansiBold + grade + ansiReset
	case "B":
		return ansiCyan + ansiBold + grade + ansiReset
	case "C":
		return ansiYellow + ansiBold + grade + ansiReset
	case "D", "F":
		return ansiRed + ansiBold + grade + ansiReset
	default:
		return ansiDim + grade + ansiReset
	}
}

func colorStatus(status scanner.Status, useColor bool) string {
	label := string(status)
	if !useColor {
		return label
	}
	switch status {
	case scanner.StatusPQCReady:
		return ansiGreen + label + ansiReset
	case scanner.StatusIntolerant, scanner.StatusLegacyTLS:
		return ansiRed + label + ansiReset
	case scanner.StatusPQCForced, scanner.StatusClassicalOnly:
		return ansiYellow + label + ansiReset
	default:
		return ansiDim + label + ansiReset
	}
}

func formatProbeSummary(r scanner.EndpointResult) string {
	if r.PQCSupportedWhenForced {
		if r.ForcedPQCKeyExchange != "" {
			return fmt.Sprintf("forced:%s (%dms)", r.ForcedPQCKeyExchange, r.PQCProbe.LatencyMS)
		}
		return fmt.Sprintf("forced (%dms)", r.PQCProbe.LatencyMS)
	}
	if r.PQCProbe.Succeeded {
		return fmt.Sprintf("ok (%dms)", r.PQCProbe.LatencyMS)
	}
	if r.PQCProbe.FailureKind != "" {
		return fmt.Sprintf("%s (%dms)", r.PQCProbe.FailureKind, r.PQCProbe.LatencyMS)
	}
	return "-"
}

func formatCertSummary(c *scanner.CertInfo) string {
	if c == nil {
		return "-"
	}
	var parts []string
	if c.KeySizeBits > 0 && !strings.Contains(c.PublicKeyAlgorithm, "Ed25519") {
		parts = append(parts, fmt.Sprintf("%s %db", c.PublicKeyAlgorithm, c.KeySizeBits))
	} else {
		parts = append(parts, c.PublicKeyAlgorithm)
	}
	if c.IsExpired {
		parts = append(parts, "EXPIRED")
	} else {
		parts = append(parts, fmt.Sprintf("%dd left", c.DaysUntilExpiry))
	}
	if !c.ChainValid && !c.IsExpired {
		parts = append(parts, "INVALID-CHAIN")
	}
	return strings.Join(parts, ", ")
}

func emptyDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
