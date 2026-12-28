package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/justmaaarco/postquantumtest/internal/diff"
	"github.com/justmaaarco/postquantumtest/internal/scanner"
)

func sampleDiff(t *testing.T) (*diff.DiffReport, string, string) {
	t.Helper()
	t0 := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(48 * time.Hour)

	base := &scanner.ScanReport{
		SchemaVersion: scanner.SchemaVersion,
		ToolName:      "postquantumtestio",
		ToolVersion:   "0.2.0",
		Vantage:       "us-east",
		StartedAt:     t0,
		CompletedAt:   t0.Add(time.Second),
		Results: []scanner.EndpointResult{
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
		},
	}
	base.Summary = scanner.ComputeSummary(base.Results)

	curr := &scanner.ScanReport{
		SchemaVersion: scanner.SchemaVersion,
		ToolName:      "postquantumtestio",
		ToolVersion:   "0.2.0",
		Vantage:       "us-east",
		StartedAt:     t1,
		CompletedAt:   t1.Add(time.Second),
		Results: []scanner.EndpointResult{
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
		},
	}
	curr.Summary = scanner.ComputeSummary(curr.Results)

	tmp := t.TempDir()
	basePath := filepath.Join(tmp, "base.json")
	currPath := filepath.Join(tmp, "curr.json")

	baseRaw, _ := json.MarshalIndent(base, "", "  ")
	currRaw, _ := json.MarshalIndent(curr, "", "  ")
	if err := os.WriteFile(basePath, baseRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(currPath, currRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	loadedBase, baseSHA, err := diff.LoadReport(basePath)
	if err != nil {
		t.Fatal(err)
	}
	loadedCurr, currSHA, err := diff.LoadReport(currPath)
	if err != nil {
		t.Fatal(err)
	}

	dr := diff.Compare(loadedBase, loadedCurr, diff.Options{
		ToolName:       "postquantumtestio",
		ToolVersion:    "0.2.0",
		ClientName:     `<script>alert("xss")</script> Acme Health`,
		AuthorName:     "Marco Di Rosa",
		BaselineFile:   basePath,
		CurrentFile:    currPath,
		BaselineSHA256: baseSHA,
		CurrentSHA256:  currSHA,
	})
	return dr, basePath, currPath
}

func TestWriteDiffFormatsAndEscaping(t *testing.T) {
	dr, _, _ := sampleDiff(t)

	var tbl bytes.Buffer
	if err := WriteDiffTable(&tbl, dr, false); err != nil {
		t.Fatalf("WriteDiffTable: %v", err)
	}
	if !strings.Contains(tbl.String(), "improved") || !strings.Contains(tbl.String(), "X25519MLKEM768") ||
		!strings.Contains(tbl.String(), "+100.0 pp") || !strings.Contains(tbl.String(), "+20 points") {
		t.Errorf("unexpected table output:\n%s", tbl.String())
	}

	var md bytes.Buffer
	if err := WriteDiffMarkdown(&md, dr); err != nil {
		t.Fatalf("WriteDiffMarkdown: %v", err)
	}
	if !strings.Contains(md.String(), `\<script\>alert("xss")\</script\>`) {
		t.Errorf("Markdown did not escape untrusted client name")
	}

	var html bytes.Buffer
	if err := WriteDiffHTML(&html, dr); err != nil {
		t.Fatalf("WriteDiffHTML: %v", err)
	}
	if strings.Contains(html.String(), `<script>alert("xss")</script>`) {
		t.Fatalf("HTML did not escape script tag")
	}
	if !strings.Contains(html.String(), dr.BaselineSHA256) {
		t.Errorf("HTML output missing baseline SHA-256")
	}
}

func TestUnknownDiffFormats(t *testing.T) {
	baseline := &scanner.ScanReport{Results: []scanner.EndpointResult{{Address: "a:443", Status: scanner.StatusUnreachable, Grade: "N/A"}}}
	current := &scanner.ScanReport{Results: []scanner.EndpointResult{{Address: "a:443", Status: scanner.StatusPQCReady, PQCReady: true, Grade: "A"}}}
	baseline.Summary = scanner.ComputeSummary(baseline.Results)
	current.Summary = scanner.ComputeSummary(current.Results)
	dr := diff.Compare(baseline, current, diff.Options{})
	var raw bytes.Buffer
	if err := WriteDiffJSON(&raw, dr); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"schema_version": "1.1.0"`, `"change": "unknown"`, `"unknown": 1`, `"pqc_pct_delta": null`, `"score_delta": null`} {
		if !strings.Contains(raw.String(), want) {
			t.Errorf("missing %q in diff JSON", want)
		}
	}
	for name, write := range map[string]func(io.Writer, *diff.DiffReport) error{
		"table":    func(w io.Writer, d *diff.DiffReport) error { return WriteDiffTable(w, d, false) },
		"markdown": WriteDiffMarkdown,
		"html":     WriteDiffHTML,
	} {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := write(&buf, dr); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"1 unknown", "Unknown outcome", "unreachable", "n/a", "observations only"} {
				if !strings.Contains(buf.String(), want) {
					t.Errorf("missing %q in %s", want, name)
				}
			}
			if strings.Contains(buf.String(), "+100.0 pp") || strings.Contains(buf.String(), "remediated") {
				t.Errorf("misleading comparison in %s", name)
			}
		})
	}
}

func TestWriteEvidenceBundle(t *testing.T) {
	dr, basePath, currPath := sampleDiff(t)
	bundleDir := filepath.Join(t.TempDir(), "bundle")

	if err := WriteEvidenceBundle(bundleDir, basePath, currPath, dr); err != nil {
		t.Fatalf("WriteEvidenceBundle: %v", err)
	}

	manifestBytes, err := os.ReadFile(filepath.Join(bundleDir, "SHA256SUMS.txt"))
	if err != nil {
		t.Fatalf("read SHA256SUMS.txt: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(string(manifestBytes)), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 entries in SHA256SUMS.txt, got %d:\n%s", len(lines), string(manifestBytes))
	}

	for _, line := range lines {
		parts := strings.Fields(line)
		if len(parts) != 2 {
			t.Fatalf("malformed SHA256SUMS line: %q", line)
		}
		wantHash, name := parts[0], parts[1]
		data, err := os.ReadFile(filepath.Join(bundleDir, name))
		if err != nil {
			t.Fatalf("missing bundled file %s: %v", name, err)
		}
		sum := sha256.Sum256(data)
		gotHash := hex.EncodeToString(sum[:])
		if gotHash != wantHash {
			t.Errorf("hash mismatch for %s: got %s, want %s", name, gotHash, wantHash)
		}
	}
}

func verifyEvidenceBundle(t *testing.T, bundleDir, origBasePath, origCurrPath string) {
	t.Helper()

	manifestBytes, err := os.ReadFile(filepath.Join(bundleDir, "SHA256SUMS.txt"))
	if err != nil {
		t.Fatalf("read SHA256SUMS.txt: %v", err)
	}

	wantOrder := []string{"baseline.json", "current.json", "diff.html", "diff.json", "diff.md"}
	lines := strings.Split(strings.TrimSpace(string(manifestBytes)), "\n")
	if len(lines) != len(wantOrder) {
		t.Fatalf("expected %d entries in SHA256SUMS.txt, got %d:\n%s", len(wantOrder), len(lines), string(manifestBytes))
	}

	for i, line := range lines {
		parts := strings.Fields(line)
		if len(parts) != 2 {
			t.Fatalf("malformed SHA256SUMS line: %q", line)
		}
		wantHash, name := parts[0], parts[1]
		if name != wantOrder[i] {
			t.Errorf("entry %d filename = %q, want %q", i, name, wantOrder[i])
		}
		data, err := os.ReadFile(filepath.Join(bundleDir, name))
		if err != nil {
			t.Fatalf("missing bundled file %s: %v", name, err)
		}
		sum := sha256.Sum256(data)
		gotHash := hex.EncodeToString(sum[:])
		if gotHash != wantHash {
			t.Errorf("hash mismatch for %s: got %s, want %s", name, gotHash, wantHash)
		}
	}

	origBase, err := os.ReadFile(origBasePath)
	if err != nil {
		t.Fatalf("read orig baseline: %v", err)
	}
	bundledBase, err := os.ReadFile(filepath.Join(bundleDir, "baseline.json"))
	if err != nil {
		t.Fatalf("read bundled baseline: %v", err)
	}
	if !bytes.Equal(origBase, bundledBase) {
		t.Errorf("baseline.json does not match source verbatim")
	}

	origCurr, err := os.ReadFile(origCurrPath)
	if err != nil {
		t.Fatalf("read orig current: %v", err)
	}
	bundledCurr, err := os.ReadFile(filepath.Join(bundleDir, "current.json"))
	if err != nil {
		t.Fatalf("read bundled current: %v", err)
	}
	if !bytes.Equal(origCurr, bundledCurr) {
		t.Errorf("current.json does not match source verbatim")
	}
}

func TestWriteEvidenceBundleDigestVariants(t *testing.T) {
	cases := []struct {
		name           string
		clearBaseline  bool
		clearCurrent   bool
		sameDirAsInput bool
	}{
		{name: "prepopulated_digests"},
		{name: "empty_digests", clearBaseline: true, clearCurrent: true},
		{name: "empty_baseline_only", clearBaseline: true},
		{name: "empty_current_only", clearCurrent: true},
		{name: "same_dir_prepopulated", sameDirAsInput: true},
		{name: "same_dir_empty_digests", clearBaseline: true, clearCurrent: true, sameDirAsInput: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dr, basePath, currPath := sampleDiff(t)
			origBase, err := os.ReadFile(basePath)
			if err != nil {
				t.Fatal(err)
			}
			origCurr, err := os.ReadFile(currPath)
			if err != nil {
				t.Fatal(err)
			}

			if tc.clearBaseline {
				dr.BaselineSHA256 = ""
			}
			if tc.clearCurrent {
				dr.CurrentSHA256 = ""
			}

			bundleDir := filepath.Join(t.TempDir(), "bundle")
			inBase, inCurr := basePath, currPath
			if tc.sameDirAsInput {
				if err := os.MkdirAll(bundleDir, 0o750); err != nil {
					t.Fatal(err)
				}
				inBase = filepath.Join(bundleDir, "baseline.json")
				inCurr = filepath.Join(bundleDir, "current.json")
				if err := os.WriteFile(inBase, origBase, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(inCurr, origCurr, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			if err := WriteEvidenceBundle(bundleDir, inBase, inCurr, dr); err != nil {
				t.Fatalf("WriteEvidenceBundle: %v", err)
			}

			verifyEvidenceBundle(t, bundleDir, basePath, currPath)
		})
	}
}

func BenchmarkWriteEvidenceBundle(b *testing.B) {
	const numEndpoints = 2500
	t0 := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(48 * time.Hour)

	baseResults := make([]scanner.EndpointResult, numEndpoints)
	currResults := make([]scanner.EndpointResult, numEndpoints)
	for i := 0; i < numEndpoints; i++ {
		host := fmt.Sprintf("svc-%04d.example.org", i)
		addr := host + ":443"
		baseResults[i] = scanner.EndpointResult{
			Address:     addr,
			Host:        host,
			Port:        "443",
			Status:      scanner.StatusClassicalOnly,
			Grade:       "B",
			TLSVersion:  "TLS 1.3",
			KeyExchange: "X25519",
			Findings:    []scanner.Finding{{Code: "HNDL_EXPOSURE"}},
		}
		if i%2 == 0 {
			currResults[i] = scanner.EndpointResult{
				Address:     addr,
				Host:        host,
				Port:        "443",
				Status:      scanner.StatusPQCReady,
				Grade:       "A",
				PQCReady:    true,
				TLSVersion:  "TLS 1.3",
				KeyExchange: "X25519MLKEM768",
			}
		} else {
			currResults[i] = baseResults[i]
		}
	}

	base := &scanner.ScanReport{
		SchemaVersion: scanner.SchemaVersion,
		ToolName:      "postquantumtestio",
		ToolVersion:   "0.3.1",
		Vantage:       "us-east",
		StartedAt:     t0,
		CompletedAt:   t0.Add(time.Minute),
		Results:       baseResults,
	}
	base.Summary = scanner.ComputeSummary(base.Results)

	curr := &scanner.ScanReport{
		SchemaVersion: scanner.SchemaVersion,
		ToolName:      "postquantumtestio",
		ToolVersion:   "0.3.1",
		Vantage:       "us-east",
		StartedAt:     t1,
		CompletedAt:   t1.Add(time.Minute),
		Results:       currResults,
	}
	curr.Summary = scanner.ComputeSummary(curr.Results)

	tmp := b.TempDir()
	basePath := filepath.Join(tmp, "base.json")
	currPath := filepath.Join(tmp, "curr.json")

	baseRaw, err := json.MarshalIndent(base, "", "  ")
	if err != nil {
		b.Fatal(err)
	}
	currRaw, err := json.MarshalIndent(curr, "", "  ")
	if err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(basePath, baseRaw, 0o600); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(currPath, currRaw, 0o600); err != nil {
		b.Fatal(err)
	}

	loadedBase, baseSHA, err := diff.LoadReport(basePath)
	if err != nil {
		b.Fatal(err)
	}
	loadedCurr, currSHA, err := diff.LoadReport(currPath)
	if err != nil {
		b.Fatal(err)
	}

	dr := diff.Compare(loadedBase, loadedCurr, diff.Options{
		ToolName:       "postquantumtestio",
		ToolVersion:    "0.3.1",
		ClientName:     "Acme Corp",
		AuthorName:     "Security Team",
		BaselineFile:   basePath,
		CurrentFile:    currPath,
		BaselineSHA256: baseSHA,
		CurrentSHA256:  currSHA,
	})

	bundleDir := filepath.Join(tmp, "bundle")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := WriteEvidenceBundle(bundleDir, basePath, currPath, dr); err != nil {
			b.Fatalf("WriteEvidenceBundle: %v", err)
		}
	}
}
