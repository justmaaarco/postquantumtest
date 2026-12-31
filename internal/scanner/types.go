package scanner

import "time"

// SchemaVersion identifies the JSON output format version.
const SchemaVersion = "1.1.0"

// MethodologyVersion identifies the TLS probe cascade and classification specification.
const MethodologyVersion = "1.1"

// Status summarizes the overall PQC and TLS readiness of an endpoint.
type Status string

const (
	StatusPQCReady      Status = "pqc_ready"
	StatusPQCForced     Status = "pqc_forced"
	StatusClassicalOnly Status = "classical_only"
	StatusIntolerant    Status = "intolerant"
	StatusLegacyTLS     Status = "legacy_tls"
	StatusUnreachable   Status = "unreachable"
)

// ProbeFailureKind classifies how the strict PQC hybrid ClientHello probe failed.
type ProbeFailureKind string

const (
	FailureNone             ProbeFailureKind = ""
	FailureCleanTLSAlert    ProbeFailureKind = "clean_tls_alert"
	FailureMiddleboxTimeout ProbeFailureKind = "middlebox_timeout"
	FailureMiddleboxReset   ProbeFailureKind = "middlebox_reset"
	FailureTCPUnreachable   ProbeFailureKind = "tcp_unreachable"
	FailureOther            ProbeFailureKind = "other_tls_error"
)

// Severity indicates the urgency of an audit finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Finding represents an actionable security or compliance observation for an endpoint.
type Finding struct {
	Code        string   `json:"code"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
	Frameworks  []string `json:"frameworks,omitempty"`
}

// CertInfo captures X.509 certificate metadata and manual chain verification status.
type CertInfo struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	DNSNames           []string  `json:"dns_names,omitempty"`
	PublicKeyAlgorithm string    `json:"public_key_algorithm"`
	KeySizeBits        int       `json:"key_size_bits"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	DaysUntilExpiry    int       `json:"days_until_expiry"`
	IsExpired          bool      `json:"is_expired"`
	ChainLength        int       `json:"chain_length"`
	ChainValid         bool      `json:"chain_valid"`
	VerifyError        string    `json:"verify_error,omitempty"`
	SerialNumber       string    `json:"serial_number"`
	SHA256Fingerprint  string    `json:"sha256_fingerprint"`
}

// ProbeDetail holds low-level telemetry from an individual TLS handshake probe.
type ProbeDetail struct {
	Succeeded   bool             `json:"succeeded"`
	LatencyMS   int64            `json:"latency_ms"`
	FailureKind ProbeFailureKind `json:"failure_kind,omitempty"`
	Error       string           `json:"error,omitempty"`
	Attempts    int              `json:"attempts,omitempty"`
}

// EndpointResult holds the complete assessment for one target endpoint.
type EndpointResult struct {
	Input                       string       `json:"input"`
	Host                        string       `json:"host"`
	LandingHost                 string       `json:"landing_host,omitempty"`
	Port                        string       `json:"port"`
	Address                     string       `json:"address"`
	ScannedAt                   time.Time    `json:"scanned_at"`
	TCPConnectMS                int64        `json:"tcp_connect_ms,omitempty"`
	Status                      Status       `json:"status"`
	Grade                       string       `json:"grade"`
	PQCReady                    bool         `json:"pqc_ready"`
	PQCPreferred                bool         `json:"pqc_preferred"`
	PQCSupportedWhenForced      bool         `json:"pqc_supported_when_forced,omitempty"`
	ForcedPQCKeyExchange        string       `json:"forced_pqc_key_exchange,omitempty"`
	HybridClientHelloIntolerant bool         `json:"hybrid_clienthello_intolerant"`
	TLSVersion                  string       `json:"tls_version,omitempty"`
	KeyExchange                 string       `json:"key_exchange,omitempty"`
	CipherSuite                 string       `json:"cipher_suite,omitempty"`
	ALPN                        string       `json:"alpn,omitempty"`
	BrowserProbe                *ProbeDetail `json:"browser_probe,omitempty"`
	PQCProbe                    ProbeDetail  `json:"pqc_probe"`
	ClassicalProbe              *ProbeDetail `json:"classical_probe,omitempty"`
	Certificate                 *CertInfo    `json:"certificate,omitempty"`
	Findings                    []Finding    `json:"findings,omitempty"`
	Error                       string       `json:"error,omitempty"`
}

// SummaryStats aggregates results across all scanned endpoints for executive reporting.
type SummaryStats struct {
	TotalTargets          int            `json:"total_targets"`
	Reachable             int            `json:"reachable"`
	Unreachable           int            `json:"unreachable"`
	PQCReady              int            `json:"pqc_ready"`
	PQCForced             int            `json:"pqc_forced"`
	PQCReadinessPct       float64        `json:"pqc_readiness_pct"`
	ClassicalOnly         int            `json:"classical_only"`
	LegacyTLS             int            `json:"legacy_tls"`
	HybridIntolerant      int            `json:"hybrid_clienthello_intolerant"`
	MiddleboxTimeouts     int            `json:"middlebox_timeouts"`
	MiddleboxResets       int            `json:"middlebox_resets"`
	CleanTLSAlerts        int            `json:"clean_tls_alerts"`
	ExpiredCerts          int            `json:"expired_certs"`
	ExpiringSoonCerts     int            `json:"expiring_soon_certs"`
	InvalidCertChains     int            `json:"invalid_cert_chains"`
	GradeDistribution     map[string]int `json:"grade_distribution"`
	OverallReadinessScore int            `json:"overall_readiness_score"`
}

// ScanReport is the top-level report produced by a scan run.
type ScanReport struct {
	SchemaVersion      string           `json:"schema_version"`
	MethodologyVersion string           `json:"methodology_version,omitempty"`
	ToolName           string           `json:"tool_name"`
	ToolVersion        string           `json:"tool_version"`
	GoVersion          string           `json:"go_version,omitempty"`
	Vantage            string           `json:"vantage,omitempty"`
	OfferedPQCGroups   []string         `json:"offered_pqc_groups,omitempty"`
	StartedAt          time.Time        `json:"started_at"`
	CompletedAt        time.Time        `json:"completed_at"`
	DurationMS         int64            `json:"duration_ms"`
	ClientName         string           `json:"client_name,omitempty"`
	AuthorName         string           `json:"author_name,omitempty"`
	ReportTitle        string           `json:"report_title,omitempty"`
	Summary            SummaryStats     `json:"summary"`
	Results            []EndpointResult `json:"results"`
}
