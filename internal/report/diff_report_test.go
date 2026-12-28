package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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

func TestWriteDiffMarkdown_EscapesAllUntrustedFields(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(24 * time.Hour)

	baseline := &scanner.ScanReport{
		SchemaVersion: scanner.SchemaVersion,
		ToolName:      "postquantumtestio",
		ToolVersion:   "0.3.1",
		Vantage:       "us-east` <script>base_vantage</script> `",
		StartedAt:     t0,
		CompletedAt:   t0.Add(time.Second),
		Results: []scanner.EndpointResult{
			{
				Address:     "example.test:443` <i>MARKER_ADDR</i> `",
				Status:      scanner.Status("classical_only` <svg onload=alert(1)> | col `"),
				Grade:       "B**) | | \n\n<!-- MARKER_GRADE -->\n\n| **",
				KeyExchange: "X25519` <b>MARKER_KEX</b> | col `",
			},
		},
	}
	baseline.Summary = scanner.ComputeSummary(baseline.Results)

	current := &scanner.ScanReport{
		SchemaVersion: scanner.SchemaVersion,
		ToolName:      "postquantumtestio",
		ToolVersion:   "0.3.1",
		Vantage:       "eu-west` <img src=x onerror=alert(1)> `",
		StartedAt:     t1,
		CompletedAt:   t1.Add(time.Second),
		Results: []scanner.EndpointResult{
			{
				Address:     "example.test:443` <i>MARKER_ADDR</i> `",
				Status:      scanner.Status("pqc_ready` <em>AFTER_STATUS</em> `"),
				Grade:       "A**) | \n<!-- AFTER_GRADE -->",
				KeyExchange: "X25519MLKEM768` <u>AFTER_KEX</u> `",
				PQCReady:    true,
			},
		},
	}
	current.Summary = scanner.ComputeSummary(current.Results)

	dr := diff.Compare(baseline, current, diff.Options{
		ToolName:       "tool<b>name</b>",
		ToolVersion:    "1.0<script>ver</script>",
		BaselineFile:   "base` <i>BASE_FILE</i> `.json",
		CurrentFile:    "curr` <b>CURR_FILE</b> `.json",
		BaselineSHA256: "abc123",
		CurrentSHA256:  "def456",
	})

	var buf bytes.Buffer
	if err := WriteDiffMarkdown(&buf, dr); err != nil {
		t.Fatalf("WriteDiffMarkdown: %v", err)
	}
	out := buf.String()
	outsideCode := stripCodeSpans(out)

	for _, raw := range []string{
		"<i>marker_addr</i>",
		"<i>MARKER_ADDR</i>",
		"<b>MARKER_KEX</b>",
		"<!-- MARKER_GRADE -->",
		"<!-- AFTER_GRADE -->",
		"<svg",
		"<script>",
		"<img",
		"<em>AFTER_STATUS</em>",
		"<u>AFTER_KEX</u>",
		"<i>BASE_FILE</i>",
		"<b>CURR_FILE</b>",
		"<b>name</b>",
	} {
		if containsUnescaped(outsideCode, raw) {
			t.Errorf("Diff Markdown outside code spans contains unescaped %q\nOutput:\n%s", raw, out)
		}
	}

	// Verify no standalone HTML comment line was injected.
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "<!--") {
			t.Errorf("unexpected standalone HTML comment line: %q", line)
		}
	}

	// Verify Endpoint Before / After Comparison table rows remain intact with 5 columns (6 unescaped pipes).
	inTable := false
	rowCount := 0
	for _, line := range strings.Split(out, "\n") {
		if line == "## Endpoint Before / After Comparison" {
			inTable = true
			continue
		}
		if inTable && strings.HasPrefix(line, "## ") {
			break
		}
		if inTable && strings.HasPrefix(line, "| ") {
			rowCount++
			if got := countUnescapedPipes(line); got != 6 {
				t.Errorf("diff table row has %d unescaped pipes, want 6: %q", got, line)
			}
		}
	}
	if rowCount != 2 { // header + 1 endpoint row
		t.Errorf("expected 2 diff table rows (header + 1 endpoint), got %d\nOutput:\n%s", rowCount, out)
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

func TestWriteEvidenceBundleLargeFlushed(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(24 * time.Hour)

	const count = 300
	baseResults := make([]scanner.EndpointResult, count)
	currResults := make([]scanner.EndpointResult, count)
	for i := range count {
		addr := fmt.Sprintf("ep-%04d.example.org:443", i)
		host := fmt.Sprintf("ep-%04d.example.org", i)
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
		currResults[i] = baseResults[i]
		if i%2 == 0 {
			currResults[i].Status = scanner.StatusPQCReady
			currResults[i].PQCReady = true
			currResults[i].Grade = "A"
			currResults[i].KeyExchange = "X25519MLKEM768"
			currResults[i].Findings = nil
		}
	}

	base := &scanner.ScanReport{
		SchemaVersion: scanner.SchemaVersion,
		ToolName:      "postquantumtestio",
		ToolVersion:   "0.3.1",
		StartedAt:     t0,
		CompletedAt:   t0.Add(time.Second),
		Summary:       scanner.ComputeSummary(baseResults),
		Results:       baseResults,
	}
	curr := &scanner.ScanReport{
		SchemaVersion: scanner.SchemaVersion,
		ToolName:      "postquantumtestio",
		ToolVersion:   "0.3.1",
		StartedAt:     t1,
		CompletedAt:   t1.Add(time.Second),
		Summary:       scanner.ComputeSummary(currResults),
		Results:       currResults,
	}

	tmp := t.TempDir()
	basePath := filepath.Join(tmp, "base.json")
	currPath := filepath.Join(tmp, "curr.json")
	baseRaw, err := json.MarshalIndent(base, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	currRaw, err := json.MarshalIndent(curr, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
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
		ToolVersion:    "0.3.1",
		BaselineFile:   basePath,
		CurrentFile:    currPath,
		BaselineSHA256: baseSHA,
		CurrentSHA256:  currSHA,
	})

	bundleDir := filepath.Join(tmp, "bundle")
	if err := WriteEvidenceBundle(bundleDir, basePath, currPath, dr); err != nil {
		t.Fatalf("WriteEvidenceBundle: %v", err)
	}

	expected := map[string]func(io.Writer) error{
		"diff.json": func(w io.Writer) error { return WriteDiffJSON(w, dr) },
		"diff.md":   func(w io.Writer) error { return WriteDiffMarkdown(w, dr) },
		"diff.html": func(w io.Writer) error { return WriteDiffHTML(w, dr) },
	}
	for name, render := range expected {
		var want bytes.Buffer
		if err := render(&want); err != nil {
			t.Fatalf("render %s: %v", name, err)
		}
		if name == "diff.html" && want.Len() <= artifactWriteBufferSize {
			t.Fatalf("expected %s to exceed %d bytes, got %d", name, artifactWriteBufferSize, want.Len())
		}
		got, err := os.ReadFile(filepath.Join(bundleDir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if !bytes.Equal(got, want.Bytes()) {
			t.Errorf("%s bytes mismatch (got %d, want %d)", name, len(got), want.Len())
		}
	}

	manifestBytes, err := os.ReadFile(filepath.Join(bundleDir, "SHA256SUMS.txt"))
	if err != nil {
		t.Fatalf("read SHA256SUMS.txt: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(manifestBytes)), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 entries in SHA256SUMS.txt, got %d", len(lines))
	}
	for _, line := range lines {
		parts := strings.Fields(line)
		if len(parts) != 2 {
			t.Fatalf("malformed SHA256SUMS line: %q", line)
		}
		data, err := os.ReadFile(filepath.Join(bundleDir, parts[1]))
		if err != nil {
			t.Fatalf("read %s: %v", parts[1], err)
		}
		sum := sha256.Sum256(data)
		if gotHash := hex.EncodeToString(sum[:]); gotHash != parts[0] {
			t.Errorf("hash mismatch for %s: got %s, want %s", parts[1], gotHash, parts[0])
		}
	}
}

type fakeArtifactWriteCloser struct {
	buf      bytes.Buffer
	writes   int
	closed   bool
	writeErr error
	closeErr error
}

func (f *fakeArtifactWriteCloser) Write(p []byte) (int, error) {
	f.writes++
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return f.buf.Write(p)
}

func (f *fakeArtifactWriteCloser) Close() error {
	f.closed = true
	return f.closeErr
}

func TestWriteBufferedErrors(t *testing.T) {
	t.Run("batches small writes and flushes", func(t *testing.T) {
		wc := &fakeArtifactWriteCloser{}
		err := writeBuffered(wc, func(w io.Writer) error {
			for range 100 {
				if _, err := io.WriteString(w, "line\n"); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !wc.closed {
			t.Fatal("expected writer to be closed")
		}
		if wc.writes != 1 {
			t.Errorf("expected 1 batched write, got %d", wc.writes)
		}
		if wc.buf.Len() != 100*len("line\n") {
			t.Errorf("got %d bytes, want %d", wc.buf.Len(), 100*len("line\n"))
		}
	})

	t.Run("flush error propagated", func(t *testing.T) {
		flushErr := errors.New("flush failed")
		wc := &fakeArtifactWriteCloser{writeErr: flushErr}
		err := writeBuffered(wc, func(w io.Writer) error {
			_, err := io.WriteString(w, "small payload")
			return err
		})
		if !errors.Is(err, flushErr) {
			t.Fatalf("got %v, want %v", err, flushErr)
		}
		if !wc.closed {
			t.Fatal("expected writer to be closed")
		}
	})

	t.Run("close error propagated", func(t *testing.T) {
		closeErr := errors.New("close failed")
		wc := &fakeArtifactWriteCloser{closeErr: closeErr}
		err := writeBuffered(wc, func(w io.Writer) error {
			_, err := io.WriteString(w, "small payload")
			return err
		})
		if !errors.Is(err, closeErr) {
			t.Fatalf("got %v, want %v", err, closeErr)
		}
		if !wc.closed {
			t.Fatal("expected writer to be closed")
		}
	})

	t.Run("writer error not overwritten by close error", func(t *testing.T) {
		fnErr := errors.New("writer failed")
		closeErr := errors.New("close failed")
		wc := &fakeArtifactWriteCloser{closeErr: closeErr}
		err := writeBuffered(wc, func(w io.Writer) error {
			return fnErr
		})
		if !errors.Is(err, fnErr) {
			t.Fatalf("got %v, want %v", err, fnErr)
		}
		if !wc.closed {
			t.Fatal("expected writer to be closed")
		}
	})
}
