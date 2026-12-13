package diff

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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

	if dr.Summary.Remediated != 2 {
		t.Errorf("Remediated = %d, want 2", dr.Summary.Remediated)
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
	if dr.Summary.PQCUpgrades != 2 {
		t.Errorf("PQCUpgrades = %d, want 2", dr.Summary.PQCUpgrades)
	}
	if dr.Summary.PQCRegressions != 1 {
		t.Errorf("PQCRegressions = %d, want 1", dr.Summary.PQCRegressions)
	}
	if dr.Summary.IntoleranceResolved != 0 || dr.Summary.Unknown != 1 {
		t.Errorf("IntoleranceResolved = %d, want 0 (one unknown)", dr.Summary.IntoleranceResolved)
	}
	if dr.Changes[0].Change != ChangeRemediated {
		t.Errorf("first sorted change = %q, want remediated", dr.Changes[0].Change)
	}
	if dr.Summary.PQCPctDelta != nil || dr.Summary.ScoreDelta != nil {
		t.Error("different endpoint populations should have no aggregate deltas")
	}
}

func TestUnknownPairsDoNotInferChange(t *testing.T) {
	ready := scanner.EndpointResult{Address: "a:443", Status: scanner.StatusPQCReady, PQCReady: true, Grade: "A"}
	intolerant := scanner.EndpointResult{
		Address: "a:443", Status: scanner.StatusIntolerant, Grade: "D", HybridClientHelloIntolerant: true,
		Findings: []scanner.Finding{{Code: "HYBRID_CLIENTHELLO_INTOLERANCE"}},
	}
	for _, status := range []scanner.Status{scanner.StatusUnreachable, "", "unknown", "future_status"} {
		missing := scanner.EndpointResult{Address: "a:443", Status: status, Grade: "N/A"}
		for _, pair := range [][2]scanner.EndpointResult{
			{missing, ready}, {ready, missing}, {missing, missing}, {intolerant, missing}, {missing, intolerant},
		} {
			t.Run(string(pair[0].Status)+"_to_"+string(pair[1].Status), func(t *testing.T) {
				dr := Compare(makeReport(time.Time{}, pair[:1]), makeReport(time.Time{}, pair[1:]), Options{})
				s := dr.Summary
				if s.Matched != 1 || s.Unknown != 1 || s.Unchanged+s.Changed+s.Remediated+s.Regressed != 0 ||
					s.PQCUpgrades+s.PQCRegressions+s.IntoleranceResolved != 0 || s.PQCPctDelta != nil || s.ScoreDelta != nil {
					t.Fatalf("unexpected summary: %+v", s)
				}
				ch := dr.Changes[0]
				if ch.Change != ChangeUnknown || ch.Before.Status != pair[0].Status || ch.After.Status != pair[1].Status ||
					ch.PQCUpgraded || ch.PQCRegressed || ch.IntoleranceResolved || len(ch.ResolvedFindings)+len(ch.NewFindings) != 0 {
					t.Errorf("unexpected endpoint change: %+v", ch)
				}
			})
		}
	}
}

func TestComparisonMetadata(t *testing.T) {
	before := makeReport(time.Time{}, []scanner.EndpointResult{{Address: "a:443", Status: scanner.StatusClassicalOnly, Grade: "B"}})
	after := makeReport(time.Time{}, []scanner.EndpointResult{{Address: "a:443", Status: scanner.StatusPQCReady, PQCReady: true, Grade: "A"}})
	legacy := Compare(before, after, Options{})
	if legacy.Summary.PQCUpgrades != 1 || !strings.Contains(legacy.ComparisonNote, "unverified") {
		t.Errorf("incomplete legacy metadata should be disclosed: %+v", legacy)
	}
	for _, r := range []*scanner.ScanReport{before, after} {
		r.GoVersion = "go1.26.0"
		r.MethodologyVersion = scanner.MethodologyVersion
		r.OfferedPQCGroups = []string{"group1", "group2"}
	}
	same := Compare(before, before, Options{})
	if same.Summary.Unchanged != 1 || same.Summary.PQCPctDelta == nil || *same.Summary.PQCPctDelta != 0 ||
		same.Summary.ScoreDelta == nil || *same.Summary.ScoreDelta != 0 || strings.Contains(same.ComparisonNote, "unverified") {
		t.Errorf("matched observations need explicit zero deltas: %+v", same)
	}
	for field, mutate := range map[string]func(*scanner.ScanReport){
		"report schema":           func(r *scanner.ScanReport) { r.SchemaVersion = "other" },
		"vantage":                 func(r *scanner.ScanReport) { r.Vantage = "us-west" },
		"methodology version":     func(r *scanner.ScanReport) { r.MethodologyVersion = "" },
		"scanner name or version": func(r *scanner.ScanReport) { r.ToolVersion = "0.3.0" },
		"Go version":              func(r *scanner.ScanReport) { r.GoVersion = "go1.26.1" },
		"ordered PQC groups":      func(r *scanner.ScanReport) { r.OfferedPQCGroups = []string{"group2", "group1"} },
	} {
		t.Run(field, func(t *testing.T) {
			other := *after
			mutate(&other)
			dr := Compare(before, &other, Options{})
			if dr.Summary.Unknown != 1 || dr.Summary.PQCUpgrades != 0 || dr.Summary.PQCPctDelta != nil ||
				dr.Summary.ScoreDelta != nil || !strings.Contains(dr.ComparisonNote, field) {
				t.Errorf("incompatible metadata should preclude inference: %+v", dr)
			}
		})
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

func TestAmbiguousEvidence(t *testing.T) {
	a := scanner.EndpointResult{Input: "a.test", Address: "a.test:443", Status: scanner.StatusClassicalOnly}
	b := a
	b.Status = scanner.StatusPQCReady
	b.PQCReady = true
	bad := a
	bad.BrowserProbe = &scanner.ProbeDetail{Succeeded: false}
	other := a
	other.Input = "other.test"
	for _, pair := range [][2][]scanner.EndpointResult{
		{{a, b}, {b}}, {{a}, {b, a}}, {{a, b}, nil}, {nil, {a, b}}, {{bad}, {b}}, {{other}, {b}}, {{b}, {bad}}, {{{}}, {{}}},
	} {
		r := Compare(makeReport(time.Time{}, pair[0]), makeReport(time.Time{}, pair[1]), Options{})
		if len(r.Changes) != 1 || r.Summary.Unknown != 1 || r.Summary.PQCUpgrades+r.Summary.PQCRegressions != 0 || r.Summary.ScoreDelta != nil {
			t.Fatalf("ambiguous rows produced a decision: %+v", r.Summary)
		}
	}
}
