package scanner

import (
	"fmt"
	"math"
)

const expiringSoonThresholdDays = 30

// evaluateResult computes status, findings, and letter grade for a scanned endpoint.
func evaluateResult(res *EndpointResult) {
	if res.Error != "" && res.TLSVersion == "" {
		res.Status = StatusUnreachable
		res.Grade = "N/A"
		return
	}

	score := 100
	var findings []Finding

	// 1. Key exchange & Post-Quantum readiness
	if !res.PQCReady {
		if res.PQCSupportedWhenForced {
			score -= 15
			findings = append(findings, Finding{
				Code:        "PQC_NOT_PREFERRED",
				Severity:    SeverityMedium,
				Title:       "Post-Quantum Key Exchange Supported Only When Forced",
				Description: fmt.Sprintf("The Go client negotiated %s with a mixed offer and %s with a hybrid-only offer. Browser results and server configuration were not measured.", valueOrUnknown(res.KeyExchange), valueOrUnknown(res.ForcedPQCKeyExchange)),
				Remediation: "Place X25519MLKEM768 ahead of classical curves (X25519, P-256) in your TLS server or load-balancer group priority, or enable client key-exchange preference.",
				Frameworks:  []string{"NIST IR 8547", "RFC 10024", "CNSA 2.0"},
			})
		} else {
			score -= 25
			findings = append(findings, Finding{
				Code:        "HNDL_EXPOSURE",
				Severity:    SeverityMedium,
				Title:       "Hybrid Key Exchange Not Observed",
				Description: fmt.Sprintf("The observed exchange was %s. This check did not establish hybrid negotiation. A failed follow-up does not rule out support.", valueOrUnknown(res.KeyExchange)),
				Remediation: "Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.",
				Frameworks:  []string{"NIST IR 8547", "CNSA 2.0", "RFC 10024", "OMB M-26-15"},
			})
		}
	}

	// 2. Hybrid ClientHello middlebox intolerance
	if res.HybridClientHelloIntolerant {
		score -= 25
		kindDesc := "timed out"
		if res.PQCProbe.FailureKind == FailureMiddleboxReset {
			kindDesc = "ended with a reset or early EOF"
		}
		findings = append(findings, Finding{
			Code:        "HYBRID_CLIENTHELLO_INTOLERANCE",
			Severity:    SeverityHigh,
			Title:       "Mixed Handshake Failed Before Classical Fallback Succeeded",
			Description: fmt.Sprintf("The mixed offer %s. A separate classical handshake succeeded. The client offers differ in several respects and the cause is unknown.", kindDesc),
			Remediation: "Compare repeat observations with authorized service logs before assigning a cause.",
			Frameworks:  []string{"RFC 8446", "RFC 10024", "NIST SP 800-52r2"},
		})
	}

	// 3. TLS Protocol Version
	isLegacyTLS := res.TLSVersion == "TLS 1.0" || res.TLSVersion == "TLS 1.1" || res.TLSVersion == "TLS 1.2"
	switch res.TLSVersion {
	case "TLS 1.0", "TLS 1.1":
		score -= 45
		findings = append(findings, Finding{
			Code:        "DEPRECATED_TLS_VERSION",
			Severity:    SeverityCritical,
			Title:       fmt.Sprintf("Deprecated Protocol Negotiated (%s)", res.TLSVersion),
			Description: "Endpoint negotiated an obsolete TLS version deprecated by RFC 8996 and prohibited by modern compliance frameworks.",
			Remediation: "Disable TLS 1.0 and TLS 1.1 immediately and enforce TLS 1.3 (with TLS 1.2 AEAD-only fallback if legacy clients require it).",
			Frameworks:  []string{"NIST SP 800-52r2", "PCI DSS 4.0", "RFC 8996"},
		})
	case "TLS 1.2":
		score -= 15
		findings = append(findings, Finding{
			Code:        "NO_TLS_1_3",
			Severity:    SeverityMedium,
			Title:       "TLS 1.3 Not Supported (TLS 1.2 Fallback)",
			Description: "Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.",
			Remediation: "Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.",
			Frameworks:  []string{"NIST SP 800-52r2", "NIST IR 8547", "CNSA 2.0"},
		})
	}

	// 4. Certificate checks (captured even when expired thanks to manual x509 verify)
	if res.Certificate != nil {
		cert := res.Certificate
		if cert.IsExpired {
			score -= 40
			findings = append(findings, Finding{
				Code:        "CERT_EXPIRED",
				Severity:    SeverityCritical,
				Title:       "TLS Certificate Expired",
				Description: fmt.Sprintf("Certificate expired on %s (%d days ago).", cert.NotAfter.Format("2006-01-02"), -cert.DaysUntilExpiry),
				Remediation: "Renew and deploy a valid certificate immediately; automate renewals via ACME.",
				Frameworks:  []string{"NIST SP 800-52r2", "SOC 2", "ISO 27001"},
			})
		} else if cert.DaysUntilExpiry <= expiringSoonThresholdDays {
			score -= 10
			findings = append(findings, Finding{
				Code:        "CERT_EXPIRING_SOON",
				Severity:    SeverityLow,
				Title:       fmt.Sprintf("TLS Certificate Expiring in %d Days", cert.DaysUntilExpiry),
				Description: fmt.Sprintf("Certificate expires on %s.", cert.NotAfter.Format("2006-01-02")),
				Remediation: "Verify automated certificate renewal is healthy before expiry.",
				Frameworks:  []string{"NIST SP 800-52r2", "ISO 27001"},
			})
		}

		if !cert.ChainValid && !cert.IsExpired {
			score -= 25
			findings = append(findings, Finding{
				Code:        "CERT_CHAIN_INVALID",
				Severity:    SeverityHigh,
				Title:       "Certificate Chain Validation Failed",
				Description: fmt.Sprintf("Manual X.509 verification failed: %s", cert.VerifyError),
				Remediation: "Ensure the full intermediate certificate chain is served and SANs match the endpoint hostname.",
				Frameworks:  []string{"NIST SP 800-52r2", "PCI DSS 4.0", "SOC 2"},
			})
		}

		if cert.PublicKeyAlgorithm == "RSA" && cert.KeySizeBits > 0 && cert.KeySizeBits < 2048 {
			score -= 35
			findings = append(findings, Finding{
				Code:        "WEAK_RSA_KEY",
				Severity:    SeverityCritical,
				Title:       fmt.Sprintf("Weak RSA Public Key (%d-bit)", cert.KeySizeBits),
				Description: "RSA keys smaller than 2048 bits do not meet baseline cryptographic strength requirements.",
				Remediation: "Re-issue certificate with ECDSA P-256/P-384 or RSA >= 2048-bit (3072-bit recommended during PQC transition).",
				Frameworks:  []string{"NIST IR 8547", "NIST SP 800-52r2", "PCI DSS 4.0"},
			})
		}
	}

	// Determine primary status
	switch {
	case res.PQCReady:
		res.Status = StatusPQCReady
	case res.HybridClientHelloIntolerant:
		res.Status = StatusIntolerant
	case isLegacyTLS:
		res.Status = StatusLegacyTLS
	case res.PQCSupportedWhenForced:
		res.Status = StatusPQCForced
	default:
		res.Status = StatusClassicalOnly
	}

	res.Findings = findings
	if !res.PQCReady && score > 89 {
		score = 89
	}
	res.Grade = scoreToGrade(score)
}

func scoreToGrade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 75:
		return "B"
	case score >= 60:
		return "C"
	case score >= 40:
		return "D"
	default:
		return "F"
	}
}

func valueOrUnknown(v string) string {
	if v == "" {
		return "unknown"
	}
	return v
}

// ComputeSummary aggregates metrics across all endpoint results.
func ComputeSummary(results []EndpointResult) SummaryStats {
	s := SummaryStats{
		TotalTargets: len(results),
		GradeDistribution: map[string]int{
			"A":   0,
			"B":   0,
			"C":   0,
			"D":   0,
			"F":   0,
			"N/A": 0,
		},
	}

	gradePoints := 0
	for _, r := range results {
		s.GradeDistribution[r.Grade]++

		if r.Status == StatusUnreachable {
			s.Unreachable++
			continue
		}
		s.Reachable++

		if r.PQCReady {
			s.PQCReady++
		} else if !r.PQCProbe.Succeeded {
			switch r.PQCProbe.FailureKind {
			case FailureMiddleboxTimeout:
				s.MiddleboxTimeouts++
			case FailureMiddleboxReset:
				s.MiddleboxResets++
			case FailureCleanTLSAlert:
				s.CleanTLSAlerts++
			}
		}

		if r.HybridClientHelloIntolerant {
			s.HybridIntolerant++
		}

		switch r.Status {
		case StatusPQCForced:
			s.PQCForced++
		case StatusClassicalOnly:
			s.ClassicalOnly++
		case StatusLegacyTLS:
			s.LegacyTLS++
		}

		if r.Certificate != nil {
			if r.Certificate.IsExpired {
				s.ExpiredCerts++
			} else if r.Certificate.DaysUntilExpiry <= expiringSoonThresholdDays {
				s.ExpiringSoonCerts++
			}
			if !r.Certificate.ChainValid {
				s.InvalidCertChains++
			}
		}

		switch r.Grade {
		case "A":
			gradePoints += 100
		case "B":
			gradePoints += 80
		case "C":
			gradePoints += 65
		case "D":
			gradePoints += 45
		case "F":
			gradePoints += 15
		}
	}

	if s.Reachable > 0 {
		s.PQCReadinessPct = math.Round((float64(s.PQCReady)/float64(s.Reachable))*1000) / 10
		s.OverallReadinessScore = int(math.Round(float64(gradePoints) / float64(s.Reachable)))
	}

	return s
}
