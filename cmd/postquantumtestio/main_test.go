package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/justmaaarco/postquantumtest/internal/diff"
	"github.com/justmaaarco/postquantumtest/internal/report"
	"github.com/justmaaarco/postquantumtest/internal/scanner"
)

func TestResolveVersion(t *testing.T) {
	for _, tc := range []struct{ name, linked, module, want string }{
		{"release binary", "0.3.0", "(devel)", "0.3.0"},
		{"release binary keeps the linked version", "0.3.0", "v0.4.0", "0.3.0"},
		{"go install at a tag", devVersion, "v0.3.0", "0.3.0"},
		{"go install at a commit", devVersion, "v0.3.1-0.20261214000000-abcdefabcdef", "0.3.1-0.20261214000000-abcdefabcdef"},
		{"local build", devVersion, "(devel)", devVersion},
		{"no module version", devVersion, "", devVersion},
	} {
		if got := resolveVersion(tc.linked, tc.module); got != tc.want {
			t.Errorf("%s: resolveVersion(%q, %q) = %q, want %q", tc.name, tc.linked, tc.module, got, tc.want)
		}
	}
}

func TestParseArgs(t *testing.T) {
	for _, tc := range []struct {
		name  string
		args  []string
		rest  []string
		quiet bool
		port  string
	}{
		{"flags first", []string{"--quiet", "-p", "8443", "a.test", "b.test"}, []string{"a.test", "b.test"}, true, "8443"},
		{"flags last", []string{"a.test", "b.test", "-p", "8443", "--quiet"}, []string{"a.test", "b.test"}, true, "8443"},
		{"flags between", []string{"a.test", "--quiet", "b.test"}, []string{"a.test", "b.test"}, true, "443"},
		{"after a terminator", []string{"a.test", "--", "--quiet"}, []string{"a.test", "--quiet"}, false, "443"},
		{"nothing", nil, nil, false, "443"},
	} {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		quiet := fs.Bool("quiet", false, "")
		port := fs.String("p", "443", "")
		rest, err := parseArgs(fs, tc.args)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if !slices.Equal(rest, tc.rest) || *quiet != tc.quiet || *port != tc.port {
			t.Errorf("%s: got %q quiet=%t port=%s, want %q quiet=%t port=%s", tc.name, rest, *quiet, *port, tc.rest, tc.quiet, tc.port)
		}
	}

	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if _, err := parseArgs(fs, []string{"a.test", "--unknown"}); err == nil {
		t.Error("an unknown flag after a target should be an error, not a target")
	}
}

func makeSampleScanReport(count int) *scanner.ScanReport {
	t0 := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	results := make([]scanner.EndpointResult, count)
	for i := range count {
		status := scanner.StatusClassicalOnly
		grade := "B"
		pqcReady := false
		kex := "X25519"
		findings := []scanner.Finding{{Code: "HNDL_EXPOSURE", Severity: "high", Title: "Classical key exchange only"}}
		if i%2 == 0 {
			status = scanner.StatusPQCReady
			grade = "A"
			pqcReady = true
			kex = "X25519MLKEM768"
			findings = nil
		}
		results[i] = scanner.EndpointResult{
			Address:     fmt.Sprintf("ep-%04d.example.org:443", i),
			Host:        fmt.Sprintf("ep-%04d.example.org", i),
			Port:        "443",
			Status:      status,
			Grade:       grade,
			PQCReady:    pqcReady,
			TLSVersion:  "TLS 1.3",
			KeyExchange: kex,
			Findings:    findings,
		}
	}
	return &scanner.ScanReport{
		SchemaVersion:      scanner.SchemaVersion,
		MethodologyVersion: scanner.MethodologyVersion,
		ToolName:           toolName,
		ToolVersion:        "0.3.1",
		StartedAt:          t0,
		CompletedAt:        t0.Add(time.Second),
		Summary:            scanner.ComputeSummary(results),
		Results:            results,
	}
}

func TestWritePrimaryOutputFlushed(t *testing.T) {
	rep := makeSampleScanReport(300)
	dir := t.TempDir()

	cases := []struct {
		format string
		render func(io.Writer) error
	}{
		{"table", func(w io.Writer) error { return report.WriteTable(w, rep, false) }},
		{"json", func(w io.Writer) error { return report.WriteJSON(w, rep) }},
		{"cbom", func(w io.Writer) error { return report.WriteCBOM(w, rep) }},
		{"markdown", func(w io.Writer) error { return report.WriteMarkdown(w, rep) }},
		{"html", func(w io.Writer) error { return report.WriteHTML(w, rep) }},
	}

	for _, tc := range cases {
		t.Run(tc.format, func(t *testing.T) {
			var want bytes.Buffer
			if err := tc.render(&want); err != nil {
				t.Fatalf("direct render: %v", err)
			}
			outPath := filepath.Join(dir, "sub", "report."+tc.format)
			if err := writePrimaryOutput(tc.format, outPath, rep, false); err != nil {
				t.Fatalf("writePrimaryOutput(%s): %v", tc.format, err)
			}
			got, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatalf("read output: %v", err)
			}
			if tc.format == "cbom" {
				if len(got) != want.Len() {
					t.Fatalf("cbom length mismatch: got %d bytes, want %d bytes", len(got), want.Len())
				}
				var gotDoc, wantDoc map[string]any
				if err := json.Unmarshal(got, &gotDoc); err != nil {
					t.Fatalf("unmarshal got cbom: %v", err)
				}
				if err := json.Unmarshal(want.Bytes(), &wantDoc); err != nil {
					t.Fatalf("unmarshal want cbom: %v", err)
				}
				delete(gotDoc, "serialNumber")
				delete(wantDoc, "serialNumber")
				gotNorm, _ := json.Marshal(gotDoc)
				wantNorm, _ := json.Marshal(wantDoc)
				if !bytes.Equal(gotNorm, wantNorm) {
					t.Fatalf("cbom content differs from direct render")
				}
				return
			}
			if !bytes.Equal(got, want.Bytes()) {
				t.Fatalf("file output for %s differs from direct render (got %d bytes, want %d bytes)", tc.format, len(got), want.Len())
			}
		})
	}

	if err := writePrimaryOutput("unknown", filepath.Join(dir, "bad.out"), rep, false); err == nil {
		t.Error("expected error for unsupported format")
	}
}

func TestWriteDiffOutputFlushed(t *testing.T) {
	base := makeSampleScanReport(300)
	curr := makeSampleScanReport(300)
	for i := range curr.Results {
		if i%3 == 0 {
			curr.Results[i].Status = scanner.StatusPQCReady
			curr.Results[i].PQCReady = true
			curr.Results[i].Grade = "A"
			curr.Results[i].KeyExchange = "X25519MLKEM768"
			curr.Results[i].Findings = nil
		}
	}
	curr.Summary = scanner.ComputeSummary(curr.Results)
	dr := diff.Compare(base, curr, diff.Options{
		ToolName:    toolName,
		ToolVersion: "0.3.1",
	})

	dir := t.TempDir()
	cases := []struct {
		format string
		render func(io.Writer) error
	}{
		{"table", func(w io.Writer) error { return report.WriteDiffTable(w, dr, false) }},
		{"json", func(w io.Writer) error { return report.WriteDiffJSON(w, dr) }},
		{"markdown", func(w io.Writer) error { return report.WriteDiffMarkdown(w, dr) }},
		{"html", func(w io.Writer) error { return report.WriteDiffHTML(w, dr) }},
	}

	for _, tc := range cases {
		t.Run(tc.format, func(t *testing.T) {
			var want bytes.Buffer
			if err := tc.render(&want); err != nil {
				t.Fatalf("direct render: %v", err)
			}
			if tc.format == "html" && want.Len() <= reportWriteBufferSize {
				t.Fatalf("expected HTML fixture to exceed buffer size (%d), got %d bytes", reportWriteBufferSize, want.Len())
			}
			outPath := filepath.Join(dir, "diff."+tc.format)
			if err := writeDiffOutput(tc.format, outPath, dr, false); err != nil {
				t.Fatalf("writeDiffOutput(%s): %v", tc.format, err)
			}
			got, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatalf("read output: %v", err)
			}
			if !bytes.Equal(got, want.Bytes()) {
				t.Fatalf("file output for %s differs from direct render (got %d bytes, want %d bytes)", tc.format, len(got), want.Len())
			}
		})
	}
}

type fakeWriteCloser struct {
	buf      bytes.Buffer
	writes   int
	closed   bool
	writeErr error
	closeErr error
}

func (f *fakeWriteCloser) Write(p []byte) (int, error) {
	f.writes++
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return f.buf.Write(p)
}

func (f *fakeWriteCloser) Close() error {
	f.closed = true
	return f.closeErr
}

func TestWriteBuffered(t *testing.T) {
	t.Run("batches small writes and flushes on success", func(t *testing.T) {
		wc := &fakeWriteCloser{}
		err := writeBuffered(wc, func(w io.Writer) error {
			for range 200 {
				if _, err := io.WriteString(w, "chunk\n"); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !wc.closed {
			t.Fatal("expected underlying writer to be closed")
		}
		if wc.writes != 1 {
			t.Errorf("expected 1 batched write on flush, got %d", wc.writes)
		}
		if wc.buf.Len() != 200*len("chunk\n") {
			t.Errorf("expected %d flushed bytes, got %d", 200*len("chunk\n"), wc.buf.Len())
		}
	})

	t.Run("propagates flush error", func(t *testing.T) {
		flushErr := errors.New("disk full on flush")
		wc := &fakeWriteCloser{writeErr: flushErr}
		err := writeBuffered(wc, func(w io.Writer) error {
			_, err := io.WriteString(w, "buffered payload")
			return err
		})
		if !errors.Is(err, flushErr) {
			t.Fatalf("got error %v, want %v", err, flushErr)
		}
		if !wc.closed {
			t.Fatal("expected underlying writer to be closed after flush error")
		}
	})

	t.Run("propagates close error", func(t *testing.T) {
		closeErr := errors.New("close failed")
		wc := &fakeWriteCloser{closeErr: closeErr}
		err := writeBuffered(wc, func(w io.Writer) error {
			_, err := io.WriteString(w, "ok")
			return err
		})
		if !errors.Is(err, closeErr) {
			t.Fatalf("got error %v, want %v", err, closeErr)
		}
		if !wc.closed {
			t.Fatal("expected underlying writer to be closed")
		}
	})

	t.Run("preserves writer error over close error", func(t *testing.T) {
		fnErr := errors.New("format error")
		closeErr := errors.New("close failed")
		wc := &fakeWriteCloser{closeErr: closeErr}
		err := writeBuffered(wc, func(w io.Writer) error {
			return fnErr
		})
		if !errors.Is(err, fnErr) {
			t.Fatalf("got error %v, want %v", err, fnErr)
		}
		if !wc.closed {
			t.Fatal("expected underlying writer to be closed after format error")
		}
	})

	t.Run("preserves flush error over close error", func(t *testing.T) {
		flushErr := errors.New("disk full on flush")
		closeErr := errors.New("close failed")
		wc := &fakeWriteCloser{writeErr: flushErr, closeErr: closeErr}
		err := writeBuffered(wc, func(w io.Writer) error {
			_, err := io.WriteString(w, "buffered payload")
			return err
		})
		if !errors.Is(err, flushErr) {
			t.Fatalf("got error %v, want %v", err, flushErr)
		}
		if !wc.closed {
			t.Fatal("expected underlying writer to be closed")
		}
	})
}

func TestCollectTargetsCIDR(t *testing.T) {
	t.Run("positional CIDR /30", func(t *testing.T) {
		got, err := collectTargetsWithStdin("", []string{"192.0.2.0/30"}, scanner.DefaultMaxCIDRHosts, strings.NewReader(""))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"192.0.2.1", "192.0.2.2"}
		if !slices.Equal(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
	})

	t.Run("file with CIDR and port", func(t *testing.T) {
		dir := t.TempDir()
		f := filepath.Join(dir, "targets.txt")
		content := "# comment\n\n192.0.2.0/30\n192.0.2.0/24:8443\n[2001:db8::/126]:8443\n"
		if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
			t.Fatalf("write targets file: %v", err)
		}
		got, err := collectTargetsWithStdin(f, nil, scanner.DefaultMaxCIDRHosts, strings.NewReader(""))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got) != 2+254+4 {
			t.Fatalf("len = %d, want %d", len(got), 2+254+4)
		}
		if got[0] != "192.0.2.1" || got[1] != "192.0.2.2" {
			t.Errorf("unexpected /30 expansion: %v", got[:2])
		}
		if got[2] != "192.0.2.1:8443" || got[255] != "192.0.2.254:8443" {
			t.Errorf("unexpected /24:8443 bounds: %q .. %q", got[2], got[255])
		}
		if got[256] != "[2001:db8::]:8443" || got[259] != "[2001:db8::3]:8443" {
			t.Errorf("unexpected IPv6 bounds: %q .. %q", got[256], got[259])
		}
	})

	t.Run("stdin CIDR with deduplication", func(t *testing.T) {
		stdin := strings.NewReader("192.0.2.1\n192.0.2.0/30\n")
		got, err := collectTargetsWithStdin("-", []string{"192.0.2.2"}, scanner.DefaultMaxCIDRHosts, stdin)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"192.0.2.1", "192.0.2.2"}
		if !slices.Equal(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
	})

	t.Run("cumulative max-cidr-hosts limit", func(t *testing.T) {
		_, err := collectTargetsWithStdin("", []string{"192.0.2.0/30", "192.0.2.4/30"}, 3, strings.NewReader(""))
		if err == nil {
			t.Fatal("expected error when cumulative CIDR hosts exceed limit")
		}
		if !strings.Contains(err.Error(), "--max-cidr-hosts") {
			t.Errorf("error %q should mention --max-cidr-hosts", err.Error())
		}
	})
}

func TestRunScanCIDRLimitExitsBeforeNetwork(t *testing.T) {
	code := runScan([]string{"--quiet", "--max-cidr-hosts", "10", "192.0.2.0/24"})
	if code != 1 {
		t.Fatalf("runScan exit code = %d, want 1", code)
	}
}

func TestRunScanFlakyServerWithCIDRAndRetryFlags(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	tlsCfg := &tls.Config{
		Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}

	startFlaky := func(t *testing.T) (string, func()) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		var count atomic.Int32
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				n := count.Add(1)
				go func(conn net.Conn, seq int32) {
					defer conn.Close()
					if seq <= 2 {
						return
					}
					_ = tls.Server(conn, tlsCfg).Handshake()
				}(c, n)
			}
		}()
		_, port, _ := net.SplitHostPort(ln.Addr().String())
		return port, func() { _ = ln.Close() }
	}

	dir := t.TempDir()

	t.Run("retry 3 succeeds via CIDR target", func(t *testing.T) {
		port, stop := startFlaky(t)
		defer stop()
		outPath := filepath.Join(dir, "retry3.json")
		code := runScan([]string{"--quiet", "--retry", "3", "--retry-delay", "5ms", "--format", "json", "-o", outPath, "127.0.0.1/32:" + port})
		if code != 0 {
			t.Fatalf("runScan exit code = %d, want 0", code)
		}
		raw, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("read json report: %v", err)
		}
		var rep scanner.ScanReport
		if err := json.Unmarshal(raw, &rep); err != nil {
			t.Fatalf("unmarshal report: %v", err)
		}
		if len(rep.Results) != 1 || !rep.Results[0].PQCReady || rep.Results[0].PQCProbe.Attempts != 3 {
			t.Fatalf("unexpected result: %+v", rep.Results)
		}
	})

	t.Run("no retries by default fails against flaky server", func(t *testing.T) {
		port, stop := startFlaky(t)
		defer stop()
		outPath := filepath.Join(dir, "retry0.json")
		code := runScan([]string{"--quiet", "--format", "json", "-o", outPath, "127.0.0.1/32:" + port})
		if code != 0 {
			t.Fatalf("runScan exit code = %d, want 0", code)
		}
		raw, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("read json report: %v", err)
		}
		var rep scanner.ScanReport
		if err := json.Unmarshal(raw, &rep); err != nil {
			t.Fatalf("unmarshal report: %v", err)
		}
		if len(rep.Results) != 1 || rep.Results[0].PQCReady || rep.Results[0].Status != scanner.StatusUnreachable {
			t.Fatalf("expected unreachable without retries, got %+v", rep.Results)
		}
	})
}
