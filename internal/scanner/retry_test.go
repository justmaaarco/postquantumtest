package scanner

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestScanOne_RetryDropsFirstTwoConnections(t *testing.T) {
	now := time.Now().UTC()
	cert, pool := generateTestCert(t, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	tlsCfg := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}

	startFlakyServer := func(t *testing.T) (string, *atomic.Int32, func()) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("tcp listen: %v", err)
		}
		var conns atomic.Int32
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				n := conns.Add(1)
				go func(conn net.Conn, seq int32) {
					defer conn.Close()
					if seq <= 2 {
						// Drop the first two connections immediately (EOF/reset).
						return
					}
					tlsConn := tls.Server(conn, tlsCfg)
					_ = tlsConn.Handshake()
				}(c, n)
			}
		}()
		return ln.Addr().String(), &conns, func() { _ = ln.Close() }
	}

	t.Run("passes with retry 3", func(t *testing.T) {
		addr, conns, stop := startFlakyServer(t)
		defer stop()

		_, port, _ := net.SplitHostPort(addr)
		sc := New(Options{
			Timeout:    2 * time.Second,
			Retries:    3,
			RetryDelay: 5 * time.Millisecond,
			RootCAs:    pool,
		})
		res := sc.ScanOne(context.Background(), "localhost:"+port)

		if !res.PQCReady {
			t.Fatalf("expected PQCReady=true, got false (status=%q, err=%q, probe=%+v)", res.Status, res.Error, res.PQCProbe)
		}
		if res.PQCProbe.Attempts != 3 {
			t.Errorf("PQCProbe.Attempts = %d, want 3", res.PQCProbe.Attempts)
		}
		if res.BrowserProbe == nil || res.BrowserProbe.Attempts != 3 {
			t.Errorf("BrowserProbe.Attempts = %+v, want 3", res.BrowserProbe)
		}
		if res.ClassicalProbe != nil {
			t.Errorf("expected no classical fallback when Probe 1 succeeded on retry, got %+v", res.ClassicalProbe)
		}
		if got := conns.Load(); got != 3 {
			t.Errorf("server saw %d connections, want 3", got)
		}
	})

	t.Run("fails with retry 0", func(t *testing.T) {
		addr, conns, stop := startFlakyServer(t)
		defer stop()

		_, port, _ := net.SplitHostPort(addr)
		sc := New(Options{
			Timeout:    2 * time.Second,
			Retries:    0,
			RetryDelay: 5 * time.Millisecond,
			RootCAs:    pool,
		})
		res := sc.ScanOne(context.Background(), "localhost:"+port)

		if res.PQCReady {
			t.Fatalf("expected PQCReady=false with retries disabled")
		}
		if res.Status != StatusUnreachable {
			t.Errorf("Status = %q, want %q", res.Status, StatusUnreachable)
		}
		if res.BrowserProbe == nil || res.BrowserProbe.Attempts != 1 {
			t.Errorf("BrowserProbe.Attempts = %+v, want 1", res.BrowserProbe)
		}
		// 1 connection for Probe 1 + 1 connection for Probe 3 fallback = 2 (both dropped).
		if got := conns.Load(); got != 2 {
			t.Errorf("server saw %d connections, want 2", got)
		}
	})
}

func TestScanOne_TransientProbe1TimeoutRetriesBeforeFallback(t *testing.T) {
	now := time.Now().UTC()
	cert, pool := generateTestCert(t, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	tlsCfg := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	defer ln.Close()

	var conns atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n := conns.Add(1)
			go func(conn net.Conn, seq int32) {
				defer conn.Close()
				if seq == 1 {
					// Stall longer than probe timeout to trigger FailureMiddleboxTimeout.
					time.Sleep(400 * time.Millisecond)
					return
				}
				tlsConn := tls.Server(conn, tlsCfg)
				_ = tlsConn.Handshake()
			}(c, n)
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	sc := New(Options{
		Timeout:    120 * time.Millisecond,
		Retries:    3,
		RetryDelay: 5 * time.Millisecond,
		RootCAs:    pool,
	})
	res := sc.ScanOne(context.Background(), "localhost:"+port)

	if !res.PQCReady {
		t.Fatalf("expected PQCReady=true after retry, got false (status=%q, err=%q, probe=%+v)", res.Status, res.Error, res.PQCProbe)
	}
	if res.HybridClientHelloIntolerant {
		t.Errorf("expected HybridClientHelloIntolerant=false when transient timeout recovers on retry")
	}
	if res.BrowserProbe == nil || res.BrowserProbe.Attempts != 2 {
		t.Errorf("BrowserProbe.Attempts = %+v, want 2", res.BrowserProbe)
	}
	if res.ClassicalProbe != nil {
		t.Errorf("expected ClassicalProbe=nil when Probe 1 recovered on retry")
	}
}

func TestScanOne_CleanTLSAlertDoesNotRetry(t *testing.T) {
	now := time.Now().UTC()
	cert, pool := generateTestCert(t, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	defer ln.Close()

	var conns atomic.Int32
	tlsCfg := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				tlsConn := tls.Server(conn, tlsCfg)
				_ = tlsConn.Handshake()
			}(c)
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	sc := New(Options{
		Timeout:    2 * time.Second,
		Retries:    3,
		RetryDelay: 50 * time.Millisecond,
		RootCAs:    pool,
	})
	res := sc.ScanOne(context.Background(), "localhost:"+port)

	if res.Status != StatusClassicalOnly {
		t.Fatalf("Status = %q, want %q", res.Status, StatusClassicalOnly)
	}
	if res.PQCProbe.FailureKind != FailureCleanTLSAlert {
		t.Fatalf("PQCProbe.FailureKind = %q, want %q", res.PQCProbe.FailureKind, FailureCleanTLSAlert)
	}
	if res.PQCProbe.Attempts != 1 {
		t.Errorf("PQCProbe.Attempts = %d, want 1 (clean TLS alert must not retry)", res.PQCProbe.Attempts)
	}
	// Exactly 2 connections total: 1 for Probe 1 (succeeded with X25519) + 1 for Probe 2 (clean TLS alert, no retries).
	if got := conns.Load(); got != 2 {
		t.Errorf("server saw %d connections, want 2", got)
	}
}

func TestScanOne_ContextCancelAbortsRetryBackoffImmediately(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	defer ln.Close()

	var conns atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			_ = c.Close()
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		// Cancel only once the first attempt has reached the server, so a slow start cannot skip it.
		for conns.Load() == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(200 * time.Millisecond)
		cancel()
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	sc := New(Options{
		Timeout:    2 * time.Second,
		Retries:    3,
		RetryDelay: 10 * time.Second,
	})

	start := time.Now()
	res := sc.ScanOne(ctx, "localhost:"+port)
	elapsed := time.Since(start)

	if elapsed > 4*time.Second {
		t.Fatalf("ScanOne took %s after context cancel, expected immediate abort during backoff", elapsed)
	}
	if res.Status != StatusUnreachable {
		t.Errorf("Status = %q, want %q", res.Status, StatusUnreachable)
	}
	if got := conns.Load(); got != 1 {
		t.Errorf("expected 1 connection attempt before cancel aborted backoff, got %d", got)
	}
}

func TestProbeDetailAttemptsJSONOmitempty(t *testing.T) {
	if SchemaVersion != "1.1.0" {
		t.Fatalf("SchemaVersion = %q, want 1.1.0", SchemaVersion)
	}

	b0, err := json.Marshal(ProbeDetail{Succeeded: true, LatencyMS: 10})
	if err != nil {
		t.Fatalf("marshal without attempts: %v", err)
	}
	if strings.Contains(string(b0), "attempts") {
		t.Errorf("expected attempts to be omitted when 0, got %s", b0)
	}

	b3, err := json.Marshal(ProbeDetail{Succeeded: true, LatencyMS: 10, Attempts: 3})
	if err != nil {
		t.Fatalf("marshal with attempts: %v", err)
	}
	if !strings.Contains(string(b3), `"attempts":3`) {
		t.Errorf("expected attempts:3 in JSON, got %s", b3)
	}
}

func TestRetryBackoffBounds(t *testing.T) {
	base := 100 * time.Millisecond
	for attempt := 1; attempt <= 20; attempt++ {
		d := retryBackoff(base, attempt)
		if d <= 0 || d > maxRetryBackoff {
			t.Fatalf("attempt %d: retryBackoff=%s out of (0, %s]", attempt, d, maxRetryBackoff)
		}
	}
	d1 := retryBackoff(base, 1)
	if d1 < base/2 || d1 > base {
		t.Errorf("attempt 1: retryBackoff=%s outside [%s, %s]", d1, base/2, base)
	}
}

func TestRetriesAreOffByDefault(t *testing.T) {
	if DefaultRetries != 0 {
		t.Fatalf("DefaultRetries = %d, want 0: the published method makes one attempt per probe", DefaultRetries)
	}
}

func TestUnknownHostIsNotRetried(t *testing.T) {
	if !isUnknownHost(&net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", IsNotFound: true}}) {
		t.Error("a name DNS says does not exist must not be retried")
	}
	if isUnknownHost(&net.DNSError{Err: "server misbehaving", IsTemporary: true}) {
		t.Error("a temporary DNS failure must stay retryable")
	}
}

func TestRetryableFailures(t *testing.T) {
	for _, tc := range []struct {
		detail ProbeDetail
		want   bool
	}{
		{ProbeDetail{FailureKind: FailureTCPUnreachable}, true},
		{ProbeDetail{FailureKind: FailureMiddleboxTimeout}, true},
		{ProbeDetail{FailureKind: FailureMiddleboxReset}, true},
		{ProbeDetail{FailureKind: FailureOther, Error: "wsarecv: An established connection was aborted by the software in your host machine."}, true},
		{ProbeDetail{FailureKind: FailureOther, Error: "tls: first record does not look like a TLS handshake"}, false},
		{ProbeDetail{FailureKind: FailureCleanTLSAlert}, false},
	} {
		if got := isRetryableFailure(tc.detail); got != tc.want {
			t.Errorf("isRetryableFailure(%+v) = %v, want %v", tc.detail, got, tc.want)
		}
	}
}
