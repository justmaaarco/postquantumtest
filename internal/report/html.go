package report

import (
	"fmt"
	"html/template"
	"io"
	"strings"

	"github.com/justmaaarco/postquantumtest/internal/scanner"
)

type htmlTemplateData struct {
	Title          string
	ClientName     string
	AuthorName     string
	AssessmentDate string
	Vantage        string
	Methodology    string
	GoVersion      string
	ToolLine       string
	Report         *scanner.ScanReport
	HasFindings    bool
}

var executiveHTMLTemplate = mustParseReportTemplate("executive", template.FuncMap{
	"upper":       strings.ToUpper,
	"join":        strings.Join,
	"probeText":   formatProbeSummary,
	"certText":    formatCertSummary,
	"emptyDash":   emptyDash,
	"gradeClass":  gradeCSSClass,
	"statusClass": statusCSSClass,
	"sevClass":    severityCSSClass,
}, `{{define "header"}}
    <div class="eyebrow">Cryptographic Posture &amp; Post-Quantum Readiness Report</div>
    <h1>{{.Title}}</h1>
    <div class="meta">
      {{if .ClientName}}<span><strong>Client:</strong> {{.ClientName}}</span>{{end}}
      {{if .AuthorName}}<span><strong>Prepared by:</strong> {{.AuthorName}}</span>{{end}}
      <span><strong>Date:</strong> {{.AssessmentDate}} UTC</span>
      {{if .Vantage}}<span><strong>Vantage:</strong> {{.Vantage}}</span>{{end}}
      {{if .Methodology}}<span><strong>Methodology:</strong> v{{.Methodology}}</span>{{end}}
      {{if .GoVersion}}<span><strong>Runtime:</strong> {{.GoVersion}}</span>{{end}}
      <span><strong>Engine:</strong> {{.ToolLine}}</span>
    </div>
{{end}}
{{define "main"}}
  <section class="kpi-section" aria-labelledby="kpi-heading">
    <h2 id="kpi-heading" class="sr-only">Executive Summary Metrics</h2>
    <dl class="grid">
      <div class="kpi">
        <dt class="label">Overall Readiness Score</dt>
        <dd class="value">{{.Report.Summary.OverallReadinessScore}} / 100</dd>
        <dd class="sub">{{.Report.Summary.Reachable}} reachable of {{.Report.Summary.TotalTargets}} targets</dd>
      </div>
      <div class="kpi">
        <dt class="label">PQC Hybrid Ready</dt>
        <dd class="value">{{printf "%.1f%%" .Report.Summary.PQCReadinessPct}}</dd>
        <dd class="sub">{{.Report.Summary.PQCReady}} default &middot; {{.Report.Summary.PQCForced}} forced-only</dd>
      </div>
      <div class="kpi">
        <dt class="label">Mixed offer failed, fallback succeeded</dt>
        <dd class="value">{{.Report.Summary.HybridIntolerant}}</dd>
        <dd class="sub">{{.Report.Summary.MiddleboxTimeouts}} timeout &middot; {{.Report.Summary.MiddleboxResets}} RST/EOF &middot; {{.Report.Summary.CleanTLSAlerts}} clean alert</dd>
      </div>
      <div class="kpi">
        <dt class="label">Certificate Hygiene</dt>
        <dd class="value">{{.Report.Summary.ExpiredCerts}} expired</dd>
        <dd class="sub">{{.Report.Summary.ExpiringSoonCerts}} expiring &le;30d &middot; {{.Report.Summary.InvalidCertChains}} invalid chain</dd>
      </div>
    </dl>
  </section>

  <section>
    <h2 id="inventory-heading">Endpoint Cryptographic Inventory</h2>
    <div class="table-wrap" tabindex="0" role="region" aria-labelledby="inventory-heading">
      <table>
        <caption class="sr-only">Endpoint Cryptographic Inventory</caption>
        <thead>
          <tr>
            <th scope="col">Endpoint</th>
            <th scope="col">Grade</th>
            <th scope="col">Status</th>
            <th scope="col">TLS</th>
            <th scope="col">Key Exchange</th>
            <th scope="col">PQC Hybrid Probe</th>
            <th scope="col">Certificate</th>
          </tr>
        </thead>
        <tbody>
          {{range .Report.Results}}
          <tr>
            <th scope="row"><code>{{if .Address}}{{.Address}}{{else}}{{.Input}}{{end}}</code></th>
            <td><span class="badge {{gradeClass .Grade}}">{{.Grade}}</span></td>
            <td><span class="badge {{statusClass .Status}}">{{.Status}}</span></td>
            <td>{{emptyDash .TLSVersion}}</td>
            <td><code>{{emptyDash .KeyExchange}}</code></td>
            <td>{{probeText .}}</td>
            <td>{{certText .Certificate}}</td>
          </tr>
          {{end}}
        </tbody>
      </table>
    </div>
  </section>

  <section aria-labelledby="findings-heading">
    <h2 id="findings-heading">Findings &amp; Compliance Impact</h2>
    {{if .HasFindings}}
      {{range .Report.Results}}
        {{$addr := .Address}}
        {{range .Findings}}
        <div class="finding {{sevClass .Severity}}">
          <h3 class="finding-title">
            <span class="badge {{sevClass .Severity}}">{{upper (printf "%s" .Severity)}}</span>
            <code>{{$addr}}</code> &mdash; {{.Title}} (<code>{{.Code}}</code>)
          </h3>
          <p>{{.Description}}</p>
          <p><strong>Remediation:</strong> {{.Remediation}}</p>
          {{if .Frameworks}}
          <div class="frameworks"><strong>Compliance mapping:</strong> {{range $i, $fw := .Frameworks}}{{if $i}} &middot; {{end}}{{$fw}}{{end}}</div>
          {{end}}
        </div>
        {{end}}
      {{end}}
    {{else}}
      <p>No critical or high-priority cryptographic findings were detected across reachable endpoints.</p>
    {{end}}
  </section>

  <section aria-labelledby="roadmap-heading">
    <h2 id="roadmap-heading">Recommended 30 / 60 / 90-Day Migration Roadmap</h2>
    <ol class="roadmap">
      <li><strong>Immediate (0&ndash;30 days):</strong> Renew expired or invalid TLS certificates, retire TLS 1.0/1.1, and compare observed handshake failures with service logs before assigning a cause.</li>
      <li><strong>Short-term (30&ndash;60 days):</strong> Upgrade TLS 1.2-only services to TLS 1.3 and enable <code>X25519MLKEM768</code> hybrid key exchange on public ingress, APIs, and CDNs to close Harvest-Now-Decrypt-Later (HNDL) exposure.</li>
      <li><strong>Ongoing (60&ndash;90+ days):</strong> Export and maintain a living CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) aligned with NIST IR 8547, NIST SP 800-52r2, CNSA 2.0, and RFC 10024, and monitor endpoints for regressions.</li>
    </ol>
  </section>
{{end}}`)

// WriteHTML writes a self-contained, print-to-PDF executive HTML report.
func WriteHTML(w io.Writer, rep *scanner.ScanReport) error {
	title := rep.ReportTitle
	if title == "" {
		title = "Post-Quantum Cryptography (PQC) & TLS Readiness Assessment"
	}

	hasFindings := false
	for _, r := range rep.Results {
		if len(r.Findings) > 0 {
			hasFindings = true
			break
		}
	}

	data := htmlTemplateData{
		Title:          title,
		ClientName:     rep.ClientName,
		AuthorName:     rep.AuthorName,
		AssessmentDate: rep.CompletedAt.UTC().Format("2006-01-02 15:04"),
		Vantage:        rep.Vantage,
		Methodology:    rep.MethodologyVersion,
		GoVersion:      rep.GoVersion,
		ToolLine:       fmt.Sprintf("%s %s", rep.ToolName, rep.ToolVersion),
		Report:         rep,
		HasFindings:    hasFindings,
	}

	return executiveHTMLTemplate.Execute(w, data)
}

func gradeCSSClass(grade string) string {
	switch grade {
	case "A":
		return "badge-green"
	case "B", "C":
		return "badge-amber"
	case "D", "F":
		return "badge-red"
	default:
		return "badge-slate"
	}
}

func statusCSSClass(st scanner.Status) string {
	switch st {
	case scanner.StatusPQCReady:
		return "badge-green"
	case scanner.StatusPQCForced, scanner.StatusClassicalOnly:
		return "badge-amber"
	case scanner.StatusIntolerant, scanner.StatusLegacyTLS:
		return "badge-red"
	default:
		return "badge-slate"
	}
}

func severityCSSClass(sev scanner.Severity) string {
	switch sev {
	case scanner.SeverityCritical, scanner.SeverityHigh:
		return "badge-red sev-" + string(sev)
	case scanner.SeverityMedium:
		return "badge-amber sev-medium"
	default:
		return "badge-slate sev-low"
	}
}
