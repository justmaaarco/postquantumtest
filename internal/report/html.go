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

var executiveHTMLTemplate = template.Must(template.New("executive").Funcs(template.FuncMap{
	"upper":       strings.ToUpper,
	"join":        strings.Join,
	"probeText":   formatProbeSummary,
	"certText":    formatCertSummary,
	"emptyDash":   emptyDash,
	"gradeClass":  gradeCSSClass,
	"statusClass": statusCSSClass,
	"sevClass":    severityCSSClass,
}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{{.Title}}{{if .ClientName}} - {{.ClientName}}{{end}}</title>
<style>
  :root {
    --bg: #f8fafc;
    --card: #ffffff;
    --ink: #0f172a;
    --muted: #475569;
    --border: #e2e8f0;
    --accent: #1d4ed8;
    --green: #15803d;
    --green-bg: #dcfce7;
    --amber: #b45309;
    --amber-bg: #fef3c7;
    --red: #b91c1c;
    --red-bg: #fee2e2;
    --slate-bg: #f1f5f9;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Helvetica, Arial, sans-serif;
    background: var(--bg);
    color: var(--ink);
    line-height: 1.5;
  }
  .container { max-width: 1100px; margin: 0 auto; padding: 32px 24px 64px; }
  header {
    background: #0f172a;
    color: #f8fafc;
    border-radius: 12px;
    padding: 28px 32px;
    margin-bottom: 24px;
  }
  header .eyebrow { font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em; color: #93c5fd; font-weight: 600; }
  header h1 { margin: 6px 0 10px; font-size: 26px; line-height: 1.2; }
  header .meta { display: flex; flex-wrap: wrap; gap: 18px; font-size: 13px; color: #cbd5e1; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 24px; }
  .kpi {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 18px 20px;
  }
  .kpi .label { font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); font-weight: 600; }
  .kpi .value { font-size: 28px; font-weight: 700; margin: 4px 0 2px; }
  .kpi .sub { font-size: 12px; color: var(--muted); }
  section {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 22px 24px;
    margin-bottom: 20px;
  }
  h2 { margin: 0 0 14px; font-size: 18px; border-bottom: 1px solid var(--border); padding-bottom: 10px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 10px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); background: #f8fafc; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; background: var(--slate-bg); padding: 2px 5px; border-radius: 4px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
  .badge-green { background: var(--green-bg); color: var(--green); }
  .badge-amber { background: var(--amber-bg); color: var(--amber); }
  .badge-red { background: var(--red-bg); color: var(--red); }
  .badge-slate { background: var(--slate-bg); color: var(--muted); }
  .finding { border-left: 4px solid var(--border); padding: 10px 14px; margin-bottom: 12px; background: #f8fafc; border-radius: 0 6px 6px 0; }
  .finding.sev-critical, .finding.sev-high { border-left-color: var(--red); }
  .finding.sev-medium { border-left-color: var(--amber); }
  .finding.sev-low { border-left-color: var(--accent); }
  .finding-title { font-weight: 700; font-size: 14px; margin-bottom: 4px; }
  .finding p { margin: 4px 0; font-size: 13px; color: #334155; }
  .frameworks { font-size: 11px; color: var(--muted); margin-top: 4px; }
  .roadmap li { margin-bottom: 10px; font-size: 14px; }
  footer { text-align: center; font-size: 12px; color: var(--muted); margin-top: 28px; }
  @media print {
    body { background: #fff; }
    .container { max-width: 100%; padding: 0; }
    header, section, .kpi { break-inside: avoid; box-shadow: none; }
  }
</style>
</head>
<body>
<div class="container">
  <header>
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
  </header>

  <div class="grid">
    <div class="kpi">
      <div class="label">Overall Readiness Score</div>
      <div class="value">{{.Report.Summary.OverallReadinessScore}} / 100</div>
      <div class="sub">{{.Report.Summary.Reachable}} reachable of {{.Report.Summary.TotalTargets}} targets</div>
    </div>
    <div class="kpi">
      <div class="label">PQC Hybrid Ready</div>
      <div class="value">{{printf "%.1f%%" .Report.Summary.PQCReadinessPct}}</div>
      <div class="sub">{{.Report.Summary.PQCReady}} default &middot; {{.Report.Summary.PQCForced}} forced-only</div>
    </div>
    <div class="kpi">
      <div class="label">Middlebox Intolerance</div>
      <div class="value">{{.Report.Summary.HybridIntolerant}}</div>
      <div class="sub">{{.Report.Summary.MiddleboxTimeouts}} timeout/blackhole &middot; {{.Report.Summary.MiddleboxResets}} RST/EOF &middot; {{.Report.Summary.CleanTLSAlerts}} clean alert</div>
    </div>
    <div class="kpi">
      <div class="label">Certificate Hygiene</div>
      <div class="value">{{.Report.Summary.ExpiredCerts}} expired</div>
      <div class="sub">{{.Report.Summary.ExpiringSoonCerts}} expiring &le;30d &middot; {{.Report.Summary.InvalidCertChains}} invalid chain</div>
    </div>
  </div>

  <section>
    <h2>Endpoint Cryptographic Inventory</h2>
    <table>
      <thead>
        <tr>
          <th>Endpoint</th>
          <th>Grade</th>
          <th>Status</th>
          <th>TLS</th>
          <th>Key Exchange</th>
          <th>PQC Hybrid Probe</th>
          <th>Certificate</th>
        </tr>
      </thead>
      <tbody>
        {{range .Report.Results}}
        <tr>
          <td><code>{{if .Address}}{{.Address}}{{else}}{{.Input}}{{end}}</code></td>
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
  </section>

  <section>
    <h2>Findings &amp; Compliance Impact</h2>
    {{if .HasFindings}}
      {{range .Report.Results}}
        {{$addr := .Address}}
        {{range .Findings}}
        <div class="finding {{sevClass .Severity}}">
          <div class="finding-title">
            <span class="badge {{sevClass .Severity}}">{{upper (printf "%s" .Severity)}}</span>
            <code>{{$addr}}</code> &mdash; {{.Title}} (<code>{{.Code}}</code>)
          </div>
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

  <section>
    <h2>Recommended 30 / 60 / 90-Day Migration Roadmap</h2>
    <ol class="roadmap">
      <li><strong>Immediate (0&ndash;30 days):</strong> Renew expired or invalid TLS certificates, retire TLS 1.0/1.1, and remediate firewalls or load balancers exhibiting ~1.2 KB hybrid <code>ClientHello</code> blackholing or TCP resets.</li>
      <li><strong>Short-term (30&ndash;60 days):</strong> Upgrade TLS 1.2-only services to TLS 1.3 and enable <code>X25519MLKEM768</code> hybrid key exchange on public ingress, APIs, and CDNs to close Harvest-Now-Decrypt-Later (HNDL) exposure.</li>
      <li><strong>Ongoing (60&ndash;90+ days):</strong> Export and maintain a living CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) aligned with NIST IR 8547, NIST SP 800-52r2, CNSA 2.0, and RFC 10024, and monitor endpoints for regressions.</li>
    </ol>
  </section>

  <footer>
    Generated by {{.ToolLine}} (<a href="https://postquantumtest.io" style="color:inherit;">postquantumtest.io</a>){{if .AuthorName}} &middot; {{.AuthorName}}{{end}} &middot; Print or save as PDF directly from your browser.
  </footer>
</div>
</body>
</html>
`))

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
