package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/justmaaarco/postquantumtest/internal/scanner"
)

func sampleReport() *scanner.ScanReport {
	now := time.Date(2026, 12, 9, 22, 0, 0, 0, time.UTC)
	results := []scanner.EndpointResult{
		{
			Input:       "pqc.example.com",
			Host:        "pqc.example.com",
			Port:        "443",
			Address:     "pqc.example.com:443",
			ScannedAt:   now,
			Status:      scanner.StatusPQCReady,
			Grade:       "A",
			PQCReady:    true,
			TLSVersion:  "TLS 1.3",
			KeyExchange: "X25519MLKEM768",
			CipherSuite: "TLS_AES_128_GCM_SHA256",
			PQCProbe:    scanner.ProbeDetail{Succeeded: true, LatencyMS: 34},
			Certificate: &scanner.CertInfo{
				Subject:            "pqc.example.com",
				Issuer:             "Example CA",
				PublicKeyAlgorithm: "ECDSA (P-256)",
				KeySizeBits:        256,
				SignatureAlgorithm: "ECDSA-SHA256",
				NotBefore:          now.Add(-30 * 24 * time.Hour),
				NotAfter:           now.Add(60 * 24 * time.Hour),
				DaysUntilExpiry:    60,
				ChainValid:         true,
				SHA256Fingerprint:  "ABCDEF123456",
			},
		},
		{
			Input:                  "forced.example.com",
			Host:                   "forced.example.com",
			Port:                   "443",
			Address:                "forced.example.com:443",
			ScannedAt:              now,
			Status:                 scanner.StatusPQCForced,
			Grade:                  "B",
			PQCReady:               false,
			PQCSupportedWhenForced: true,
			ForcedPQCKeyExchange:   "X25519MLKEM768",
			TLSVersion:             "TLS 1.3",
			KeyExchange:            "X25519",
			CipherSuite:            "TLS_AES_128_GCM_SHA256",
			PQCProbe:               scanner.ProbeDetail{Succeeded: true, LatencyMS: 22},
		},
		{
			Input:                       "legacy.example.com",
			Host:                        "legacy.example.com",
			Port:                        "443",
			Address:                     "legacy.example.com:443",
			ScannedAt:                   now,
			Status:                      scanner.StatusIntolerant,
			Grade:                       "D",
			PQCReady:                    false,
			HybridClientHelloIntolerant: true,
			TLSVersion:                  "TLS 1.2",
			KeyExchange:                 "X25519",
			CipherSuite:                 "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
			PQCProbe: scanner.ProbeDetail{
				Succeeded:   false,
				LatencyMS:   4001,
				FailureKind: scanner.FailureMiddleboxTimeout,
				Error:       "i/o timeout",
			},
			Findings: []scanner.Finding{
				{
					Code:        "HYBRID_CLIENTHELLO_INTOLERANCE",
					Severity:    scanner.SeverityHigh,
					Title:       "Middlebox Intolerance",
					Description: "Dropped ~1.2 KB hybrid ClientHello",
					Remediation: "Update firewall firmware",
					Frameworks:  []string{"NIST SP 800-52r2"},
				},
			},
		},
	}

	return &scanner.ScanReport{
		SchemaVersion:      scanner.SchemaVersion,
		MethodologyVersion: scanner.MethodologyVersion,
		ToolName:           "postquantumtestio",
		ToolVersion:        "0.2.0",
		GoVersion:          "go1.26.0",
		Vantage:            "us-east",
		StartedAt:          now,
		CompletedAt:        now.Add(2 * time.Second),
		DurationMS:         2000,
		ClientName:         `<script>alert("xss")</script> Acme Bank`,
		AuthorName:         "Marco Di Rosa",
		Summary:            scanner.ComputeSummary(results),
		Results:            results,
	}
}

func TestWriteCBOM(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteCBOM(&buf, sampleReport()); err != nil {
		t.Fatalf("WriteCBOM error: %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid CBOM JSON: %v", err)
	}

	if parsed["bomFormat"] != "CycloneDX" {
		t.Errorf("bomFormat = %v, want CycloneDX", parsed["bomFormat"])
	}
	if parsed["specVersion"] != "1.6" {
		t.Errorf("specVersion = %v, want 1.6", parsed["specVersion"])
	}
	if !strings.Contains(buf.String(), `"nistQuantumSecurityLevel": 3`) {
		t.Errorf("expected ML-KEM-768 NIST quantum security level 3 in CBOM output")
	}
	if !strings.Contains(buf.String(), `"assetType": "certificate"`) {
		t.Errorf("expected certificate asset in CBOM output")
	}
	if !strings.Contains(buf.String(), `"postquantumtestio:pqc_supported_when_forced"`) {
		t.Errorf("expected pqc_supported_when_forced property in CBOM output")
	}

	// Verify SecP384r1MLKEM1024 maps to NIST Quantum Security Level 5 (CNSA 2.0)
	cnsaProps := buildKEXCryptoProps("SecP384r1MLKEM1024")
	if cnsaProps.AlgorithmProperties == nil || cnsaProps.AlgorithmProperties.NistQuantumSecurityLevel != 5 {
		t.Errorf("expected SecP384r1MLKEM1024 NIST quantum level 5, got %+v", cnsaProps.AlgorithmProperties)
	}
	fipsProps := buildKEXCryptoProps("SecP256r1MLKEM768")
	if fipsProps.AlgorithmProperties == nil || fipsProps.AlgorithmProperties.NistQuantumSecurityLevel != 3 {
		t.Errorf("expected SecP256r1MLKEM768 NIST quantum level 3, got %+v", fipsProps.AlgorithmProperties)
	}
}

func TestWriteHTML_EscapesUntrustedContent(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteHTML(&buf, sampleReport()); err != nil {
		t.Fatalf("WriteHTML error: %v", err)
	}

	out := buf.String()
	if strings.Contains(out, `<script>alert("xss")</script>`) {
		t.Fatalf("HTML output did not escape script tag in ClientName")
	}
	if !strings.Contains(out, "Acme Bank") {
		t.Errorf("expected client name in HTML report")
	}
	if !strings.Contains(out, "X25519MLKEM768") {
		t.Errorf("expected X25519MLKEM768 in HTML report")
	}
}

func TestWriteMarkdownAndTable(t *testing.T) {
	rep := sampleReport()

	var mdBuf bytes.Buffer
	if err := WriteMarkdown(&mdBuf, rep); err != nil {
		t.Fatalf("WriteMarkdown error: %v", err)
	}
	if !strings.Contains(mdBuf.String(), "HYBRID_CLIENTHELLO_INTOLERANCE") {
		t.Errorf("expected finding code in Markdown report")
	}

	var tblBuf bytes.Buffer
	if err := WriteTable(&tblBuf, rep, false); err != nil {
		t.Fatalf("WriteTable error: %v", err)
	}
	if !strings.Contains(tblBuf.String(), "X25519MLKEM768") {
		t.Errorf("expected X25519MLKEM768 in table output")
	}
	if !strings.Contains(tblBuf.String(), "pqc_forced") {
		t.Errorf("expected pqc_forced status in table output")
	}
	if !strings.Contains(mdBuf.String(), "us-east") {
		t.Errorf("expected vantage in Markdown report")
	}
}
