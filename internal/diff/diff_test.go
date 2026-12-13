package diff

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/justmaaarco/postquantumtest/internal/scanner"
)

func makeReport(ts time.Time, results []scanner.EndpointResult) *scanner.ScanReport {
	return &scanner.ScanReport{
		SchemaVersion: scanner.SchemaVersion,
		ToolName:      "postquantumtestio",
		ToolVersion:   "0.2.0",
		Vantage:       "us-east",
		StartedAt:     ts,
		CompletedAt:   ts.Add(time.Second),
		Summary:       scanner.ComputeSummary(results),
		Results:       results,
	}
}

func TestCompare_AllChangeKinds(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	t1 := t0.Add(7 * 24 * time.Hour)

	baseline := makeReport(t0, []scanner.EndpointResult{
		{
			Address:     "portal.example.org:443",
			Host:        "portal.example.org",
			Port:        "443",
			Status:      scanner.StatusClassicalOnly,
			Grade:       "B",
			TLSVersion:  "TLS 1.3",
			KeyExchange: "X25519",
			Findings:    []scanner.Finding{{Code: "HNDL_EXPOSURE"}},
		},
		{
			Address:                "forced.example.org:443",
			Host:                   "forced.example.org",
			Port:                   "443",
			Status:                 scanner.StatusPQCForced,
			Grade:                  "B",
			TLSVersion:             "TLS 1.3",
			KeyExchange:            "X25519",
			PQCSupportedWhenForced: true,
			ForcedPQCKeyExchange:   "X25519MLKEM768",
			Findings:               []scanner.Finding{{Code: "PQC_NOT_PREFERRED"}},
		},
		{
			Address:                     "gw.example.org:443",
			Host:                        "gw.example.org",
			Port:                        "443",
			Status:                      scanner.StatusIntolerant,
			Grade:                       "D",
			TLSVersion:                  "TLS 1.2",
			KeyExchange:                 "X25519",
			HybridClientHelloIntolerant: true,
			Findings:                    []scanner.Finding{{Code: "HYBRID_CLIENTHELLO_INTOLERANCE"}, {Code: "HNDL_EXPOSURE"}},
		},
		{
			Address:     "api.example.org:443",
			Host:        "api.example.org",
			Port:        "443",
			Status:      scanner.StatusPQCReady,
			Grade:       "A",
			PQCReady:    true,
			TLSVersion:  "TLS 1.3",
			KeyExchange: "X25519MLKEM768",
		},
		{
			Address:     "steady.example.org:443",
			Host:        "steady.example.org",
			Port:        "443",
			Status:      scanner.StatusPQCReady,
			Grade:       "A",
			PQCReady:    true,
			TLSVersion:  "TLS 1.3",
			KeyExchange: "X25519MLKEM768",
		},
		{
			Address: "retired.example.org:443",
			Host:    "retired.example.org",
			Port:    "443",
			Status:  scanner.StatusClassicalOnly,
			Grade:   "B",
		},
	})

	current := makeReport(t1, []scanner.EndpointResult{
		{
			Address:     "portal.example.org:443",
			Host:        "portal.example.org",
			Port:        "443",
			Status:      scanner.StatusPQCReady,
			Grade:       "A",
			PQCReady:    true,
			TLSVersion:  "TLS 1.3",
			KeyExchange: "X25519MLKEM768",
		},
		{
			Address:     "forced.example.org:443",
			Host:        "forced.example.org",
			Port:        "443",
			Status:      scanner.StatusPQCReady,
			Grade:       "A",
			PQCReady:    true,
			TLSVersion:  "TLS 1.3",
			KeyExchange: "X25519MLKEM768",
		},
		{
			Address:     "gw.example.org:443",
			Host:        "gw.example.org",
			Port:        "443",
			Status:      scanner.StatusPQCReady,
			Grade:       "A",
			PQCReady:    true,
			TLSVersion:  "TLS 1.3",
			KeyExchange: "X25519MLKEM768",
		},
		{
			Address:     "api.example.org:443",
			Host:        "api.example.org",
			Port:        "443",
			Status:      scanner.StatusClassicalOnly,
			Grade:       "B",
			TLSVersion:  "TLS 1.3",
			KeyExchange: "X25519",
			Findings:    []scanner.Finding{{Code: "HNDL_EXPOSURE"}},
		},
		{
			Address:     "steady.example.org:443",
			Host:        "steady.example.org",
			Port:        "443",
			Status:      scanner.StatusPQCReady,
			Grade:       "A",
			PQCReady:    true,
			TLSVersion:  "TLS 1.3",
			KeyExchange: "X25519MLKEM768",
		},
		{
			Address:     "new.example.org:443",
			Host:        "new.example.org",
			Port:        "443",
			Status:      scanner.StatusPQCReady,
			Grade:       "A",
			PQCReady:    true,
			TLSVersion:  "TLS 1.3",
			KeyExchange: "X25519MLKEM768",
		},
	})

	dr := Compare(baseline, current, Options{
		ClientName: "Example Bank US",
		AuthorName: "Marco Di Rosa",
	})

	if dr.Summary.Remediated != 3 {
		t.Errorf("Remediated = %d, want 3", dr.Summary.Remediated)
	}
	if dr.Summary.Regressed != 1 {
		t.Errorf("Regressed = %d, want 1", dr.Summary.Regressed)
	}
	if dr.Summary.Unchanged != 1 {
		t.Errorf("Unchanged = %d, want 1", dr.Summary.Unchanged)
	}
	if dr.Summary.Added != 1 {
		t.Errorf("Added = %d, want 1", dr.Summary.Added)
	}
	if dr.Summary.Removed != 1 {
		t.Errorf("Removed = %d, want 1", dr.Summary.Removed)
	}
	if dr.Summary.PQCUpgrades != 3 {
		t.Errorf("PQCUpgrades = %d, want 3", dr.Summary.PQCUpgrades)
	}
	if dr.Summary.PQCRegressions != 1 {
		t.Errorf("PQCRegressions = %d, want 1", dr.Summary.PQCRegressions)
	}
	if dr.Summary.IntoleranceResolved != 1 {
		t.Errorf("IntoleranceResolved = %d, want 1", dr.Summary.IntoleranceResolved)
	}
	if dr.Changes[0].Change != ChangeRemediated {
		t.Errorf("first sorted change = %q, want remediated", dr.Changes[0].Change)
	}
}

func TestLoadReport_SHA256(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rep.json")
	rep := makeReport(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC), nil)
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	loaded, digest, err := LoadReport(path)
	if err != nil {
		t.Fatalf("LoadReport: %v", err)
	}
	want := sha256.Sum256(raw)
	if digest != hex.EncodeToString(want[:]) {
		t.Errorf("digest = %s, want %s", digest, hex.EncodeToString(want[:]))
	}
	if loaded.Vantage != "us-east" {
		t.Errorf("Vantage = %q, want us-east", loaded.Vantage)
	}
}
