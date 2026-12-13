package scanner

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Options configures scanner concurrency, timeouts, and trust roots.
type Options struct {
	Concurrency     int
	Timeout         time.Duration
	DefaultPort     string
	FollowRedirects bool
	RootCAs         *x509.CertPool // nil uses system roots
	Now             func() time.Time
}

// Scanner performs concurrent Post-Quantum and classical TLS assessments.
type Scanner struct {
	opts Options
}

// New creates a Scanner with safe defaults applied.
func New(opts Options) *Scanner {
	if opts.Concurrency <= 0 {
		opts.Concurrency = 20
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 8 * time.Second
	}
	if opts.DefaultPort == "" {
		opts.DefaultPort = "443"
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Scanner{opts: opts}
}

// NormalizeTarget parses raw inputs like "example.com", "https://example.com/path",
// "example.com:8443", or "[::1]:443" into host, port, and dial address.
func NormalizeTarget(raw, defaultPort string) (host, port, address string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", "", errors.New("empty target")
	}
	if defaultPort == "" {
		defaultPort = "443"
	}

	if strings.Contains(trimmed, "://") {
		u, parseErr := url.Parse(trimmed)
		if parseErr != nil {
			return "", "", "", fmt.Errorf("invalid URL %q: %w", raw, parseErr)
		}
		if u.Hostname() == "" {
			return "", "", "", fmt.Errorf("missing hostname in %q", raw)
		}
		host = u.Hostname()
		port = u.Port()
		if port == "" {
			port = defaultPort
		}
		return host, port, net.JoinHostPort(host, port), nil
	}

	// Strip trailing path if user passed "example.com/login" without scheme
	if idx := strings.IndexByte(trimmed, '/'); idx != -1 {
		trimmed = trimmed[:idx]
	}

	if h, p, splitErr := net.SplitHostPort(trimmed); splitErr == nil {
		host = h
		port = p
	} else {
		host = strings.Trim(trimmed, "[]")
		port = defaultPort
	}

	if host == "" {
		return "", "", "", fmt.Errorf("missing hostname in %q", raw)
	}
	return host, port, net.JoinHostPort(host, port), nil
}

// ScanAll scans all targets concurrently while preserving input order.
func (s *Scanner) ScanAll(ctx context.Context, targets []string, onProgress func(done, total int, res EndpointResult)) []EndpointResult {
	results := make([]EndpointResult, len(targets))
	if len(targets) == 0 {
		return results
	}

	workerCount := s.opts.Concurrency
	if workerCount > len(targets) {
		workerCount = len(targets)
	}

	type job struct {
		index  int
		target string
	}

	jobs := make(chan job, len(targets))
	for i, t := range targets {
		jobs <- job{index: i, target: t}
	}
	close(jobs)

	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		completed int
	)

	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				res := s.ScanOne(ctx, j.target)
				results[j.index] = res

				if onProgress != nil {
					mu.Lock()
					completed++
					done := completed
					mu.Unlock()
					onProgress(done, len(targets), res)
				}
			}
		}()
	}

	wg.Wait()
	return results
}

// ScanOne records what a mixed Go TLS offer negotiates. A classical TLS 1.3
// result can trigger a hybrid-only offer. After failure a separate classical
// offer can be tried. Neither difference identifies a cause or models all clients.
// The chain is checked manually to retain observations of invalid certificates.
func (s *Scanner) ScanOne(ctx context.Context, rawTarget string) EndpointResult {
	now := s.opts.Now().UTC()
	res := EndpointResult{
		Input:     rawTarget,
		ScannedAt: now,
	}

	host, port, addr, err := NormalizeTarget(rawTarget, s.opts.DefaultPort)
	if err != nil {
		res.Error = err.Error()
		evaluateResult(&res)
		return res
	}
	if s.opts.FollowRedirects && port == "443" {
		if landing := resolveLandingHost(ctx, host, port, s.opts.Timeout); landing != "" && !strings.EqualFold(landing, host) {
			res.LandingHost = landing
			host = landing
			addr = net.JoinHostPort(landing, port)
		}
	}
	res.Host = host
	res.Port = port
	res.Address = addr

	// Step 1: Record TCP and DNS failures separately from TLS failures.
	tcpConn, tcpMS, err := s.dialTCP(ctx, addr)
	if err != nil {
		res.PQCProbe = ProbeDetail{
			Succeeded:   false,
			LatencyMS:   tcpMS,
			FailureKind: FailureTCPUnreachable,
			Error:       err.Error(),
		}
		res.Error = fmt.Sprintf("tcp connect failed: %v", err)
		evaluateResult(&res)
		return res
	}
	res.TCPConnectMS = tcpMS

	// Step 2: Probe 1 — Mixed Go offer
	browserCfg := &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		CurvePreferences:   BrowserCurves(),
		InsecureSkipVerify: true, // #nosec G402 -- probe only; the chain is verified manually via inspectCertificates
		NextProtos:         []string{"h2", "http/1.1"},
	}

	browserState, browserDetail := s.runTLSHandshake(ctx, tcpConn, browserCfg)
	res.BrowserProbe = &browserDetail

	if browserDetail.Succeeded {
		applyConnectionState(&res, browserState, host, s.opts.RootCAs, now)

		if IsPQCCurve(browserState.CurveID) {
			// Case 1a: Negotiated hybrid ML-KEM with this mixed Go offer.
			res.PQCReady = true
			res.PQCPreferred = true
			res.PQCProbe = browserDetail
			evaluateResult(&res)
			return res
		}

		if browserState.Version == tls.VersionTLS13 {
			// Case 1b: TLS 1.3 server chose a classical group. Run Probe 2 (strict PQ-only)
			// to tell "supported but not preferred" (pqc_forced) from "not supported".
			pqcTCP, _, pqcDialErr := s.dialTCP(ctx, addr)
			if pqcDialErr != nil {
				res.PQCProbe = ProbeDetail{
					Succeeded:   false,
					FailureKind: FailureTCPUnreachable,
					Error:       pqcDialErr.Error(),
				}
				evaluateResult(&res)
				return res
			}

			pqcCfg := browserCfg.Clone()
			pqcCfg.MinVersion = tls.VersionTLS13
			pqcCfg.CurvePreferences = PQCCurves()
			pqcState, pqcDetail := s.runTLSHandshake(ctx, pqcTCP, pqcCfg)
			res.PQCProbe = pqcDetail
			if pqcDetail.Succeeded && IsPQCCurve(pqcState.CurveID) {
				res.PQCSupportedWhenForced = true
				res.ForcedPQCKeyExchange = curveName(pqcState.CurveID)
			}
		} else {
			// Case 1c: TLS 1.2 or older cannot carry ML-KEM.
			res.PQCProbe = ProbeDetail{
				Succeeded:   false,
				FailureKind: FailureCleanTLSAlert,
				Error:       fmt.Sprintf("server negotiated %s (TLS 1.3 required for ML-KEM)", res.TLSVersion),
			}
		}

		evaluateResult(&res)
		return res
	}

	// Probe 1 failed: record failure telemetry on PQCProbe and try Probe 3 (small classical ClientHello).
	res.PQCProbe = browserDetail

	// Step 3: Probe 3 — small classical-only TLS fallback
	fallbackTCP, _, err := s.dialTCP(ctx, addr)
	if err != nil {
		res.ClassicalProbe = &ProbeDetail{
			Succeeded:   false,
			FailureKind: FailureTCPUnreachable,
			Error:       err.Error(),
		}
		res.Error = fmt.Sprintf("pqc probe failed (%s) and fallback tcp connect failed: %v", browserDetail.FailureKind, err)
		evaluateResult(&res)
		return res
	}

	classicalCfg := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS10,
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
			tls.CurveP521,
		},
		// Offer legacy suites too, so RSA-key-exchange and 3DES-only servers are
		// measured instead of being reported as unreachable.
		CipherSuites:       classicalCipherSuites(),
		InsecureSkipVerify: true, // #nosec G402 -- probe only; the chain is verified manually via inspectCertificates
		NextProtos:         []string{"h2", "http/1.1"},
	}

	classicalState, classicalDetail := s.runTLSHandshake(ctx, fallbackTCP, classicalCfg)
	res.ClassicalProbe = &classicalDetail

	if classicalDetail.Succeeded {
		applyConnectionState(&res, classicalState, host, s.opts.RootCAs, now)
		// Legacy label for a failed mixed handshake followed by classical success.
		// These observations cannot identify a middlebox or isolate a size effect.
		if browserDetail.FailureKind == FailureMiddleboxTimeout || browserDetail.FailureKind == FailureMiddleboxReset {
			res.HybridClientHelloIntolerant = true
		}
	} else {
		res.Error = fmt.Sprintf("pqc probe failed (%s: %s); classical probe failed (%s)",
			browserDetail.FailureKind, browserDetail.Error, classicalDetail.Error)
	}

	evaluateResult(&res)
	return res
}

func (s *Scanner) dialTCP(ctx context.Context, addr string) (net.Conn, int64, error) {
	dialCtx, cancel := context.WithTimeout(ctx, s.opts.Timeout)
	defer cancel()

	start := time.Now()
	dialer := &net.Dialer{Timeout: s.opts.Timeout}
	conn, err := dialer.DialContext(dialCtx, "tcp", addr)
	elapsed := time.Since(start).Milliseconds()
	return conn, elapsed, err
}

func (s *Scanner) runTLSHandshake(ctx context.Context, rawConn net.Conn, cfg *tls.Config) (tls.ConnectionState, ProbeDetail) {
	defer rawConn.Close()

	hsCtx, cancel := context.WithTimeout(ctx, s.opts.Timeout)
	defer cancel()

	_ = rawConn.SetDeadline(time.Now().Add(s.opts.Timeout))
	tlsConn := tls.Client(rawConn, cfg)

	start := time.Now()
	err := tlsConn.HandshakeContext(hsCtx)
	elapsed := time.Since(start).Milliseconds()

	if err != nil {
		return tls.ConnectionState{}, ProbeDetail{
			Succeeded:   false,
			LatencyMS:   elapsed,
			FailureKind: classifyHandshakeError(err),
			Error:       err.Error(),
		}
	}

	return tlsConn.ConnectionState(), ProbeDetail{
		Succeeded: true,
		LatencyMS: elapsed,
	}
}

// classicalCipherSuites returns every TLS 1.0–1.2 cipher suite crypto/tls
// implements, including the RSA key exchange (Go 1.22) and 3DES (Go 1.23)
// suites that Go no longer offers by default. Without them the fallback probe
// cannot complete a handshake with legacy-only servers, which are the most
// exposed to Harvest-Now-Decrypt-Later. The probe never sends application data.
// TLS 1.3 suites are not configurable and are skipped.
func classicalCipherSuites() []uint16 {
	var ids []uint16
	add := func(suites []*tls.CipherSuite) {
		for _, cs := range suites {
			for _, v := range cs.SupportedVersions {
				if v <= tls.VersionTLS12 {
					ids = append(ids, cs.ID)
					break
				}
			}
		}
	}
	add(tls.CipherSuites())
	add(tls.InsecureCipherSuites())
	return ids
}

func applyConnectionState(res *EndpointResult, st tls.ConnectionState, host string, roots *x509.CertPool, now time.Time) {
	res.TLSVersion = tlsVersionName(st.Version)
	res.KeyExchange = curveName(st.CurveID)
	res.CipherSuite = tls.CipherSuiteName(st.CipherSuite)
	res.ALPN = st.NegotiatedProtocol
	res.Certificate = inspectCertificates(st.PeerCertificates, host, roots, now)
}

func classifyHandshakeError(err error) ProbeFailureKind {
	if err == nil {
		return FailureNone
	}

	// Clean TLS alert from the peer (e.g. handshake_failure, protocol_version, illegal_parameter)
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) || strings.Contains(err.Error(), "remote error: tls:") {
		return FailureCleanTLSAlert
	}

	// Timeout / silent packet drop (blackhole) after TCP connect succeeded
	if errors.Is(err, context.DeadlineExceeded) {
		return FailureMiddleboxTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return FailureMiddleboxTimeout
	}

	// TCP RST or abrupt connection close right after ClientHello
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) {
		return FailureMiddleboxReset
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "connection reset") ||
		strings.Contains(lower, "forcibly closed") ||
		strings.Contains(lower, "broken pipe") ||
		strings.Contains(lower, "eof") {
		return FailureMiddleboxReset
	}

	// Peer responded with a non-TLS version error (e.g. TLS 1.2 server rejecting TLS 1.3-only probe)
	if strings.Contains(lower, "unsupported version") || strings.Contains(lower, "protocol version") {
		return FailureCleanTLSAlert
	}

	return FailureOther
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		if v == 0 {
			return ""
		}
		return fmt.Sprintf("0x%04x", v)
	}
}

func resolveLandingHost(ctx context.Context, host, port string, timeout time.Duration) string {
	if port != "443" || host == "" {
		return ""
	}
	reqTimeout := timeout
	if reqTimeout <= 0 || reqTimeout > 5*time.Second {
		reqTimeout = 5 * time.Second
	}
	rctx, cancel := context.WithTimeout(ctx, reqTimeout)
	defer cancel()

	client := &http.Client{
		Timeout: reqTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			if !sameParentDomain(host, req.URL.Hostname()) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	targetURL := "https://" + host + "/"
	for _, method := range []string{http.MethodHead, http.MethodGet} {
		req, err := http.NewRequestWithContext(rctx, method, targetURL, nil)
		if err != nil {
			return ""
		}
		resp, err := client.Do(req)
		if err != nil {
			return ""
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		if method == http.MethodHead && (resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusForbidden) {
			continue
		}
		finalHost := strings.ToLower(strings.TrimSuffix(resp.Request.URL.Hostname(), "."))
		if finalHost != "" && sameParentDomain(host, finalHost) {
			return finalHost
		}
		return ""
	}
	return ""
}

// sameParentDomain reports whether two hostnames share the same registrable parent domain.
func sameParentDomain(a, b string) bool {
	pa := parentDomain(a)
	pb := parentDomain(b)
	return pa != "" && pa == pb
}

func parentDomain(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return ""
	}
	if net.ParseIP(h) != nil {
		return h
	}
	parts := strings.Split(h, ".")
	if len(parts) <= 2 {
		return h
	}
	twoPartSuffixes := map[string]bool{
		"co.uk": true, "gov.uk": true, "org.uk": true, "ac.uk": true,
		"com.au": true, "gov.au": true, "gob.es": true,
	}
	last2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if twoPartSuffixes[last2] && len(parts) >= 3 {
		return parts[len(parts)-3] + "." + last2
	}
	return last2
}

// PQCCurves returns the ordered list of standardized hybrid Post-Quantum key
// exchange groups supported by Go's crypto/tls (FIPS 203 ML-KEM hybrids).
func PQCCurves() []tls.CurveID {
	return []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
	}
}

// BrowserCurves returns the mixed set of groups configured for Go:
// standardized hybrid ML-KEM curves first, followed by classical curves.
func BrowserCurves() []tls.CurveID {
	return append(PQCCurves(),
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
		tls.CurveP521,
	)
}

// OfferedPQCGroupNames returns the canonical names of the hybrid ML-KEM curves
// configured for the mixed and strict PQC offers.
func OfferedPQCGroupNames() []string {
	curves := PQCCurves()
	names := make([]string, len(curves))
	for i, c := range curves {
		names[i] = curveName(c)
	}
	return names
}

// IsPQCCurve reports whether a negotiated TLS CurveID uses Post-Quantum ML-KEM.
func IsPQCCurve(c tls.CurveID) bool {
	switch c {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	default:
		return false
	}
}

func curveName(c tls.CurveID) string {
	switch c {
	case 0:
		return "RSA/Static"
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	default:
		return c.String()
	}
}
