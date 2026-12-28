package report

import "html/template"

// reportBaseHTML is the shared accessible, self-contained HTML shell reused by
// both executive scan reports and snapshot comparison reports.
const reportBaseHTML = `<!DOCTYPE html>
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
  .sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    padding: 0;
    margin: -1px;
    overflow: hidden;
    clip: rect(0, 0, 0, 0);
    white-space: nowrap;
    border: 0;
  }
  .skip-link {
    position: absolute;
    left: 16px;
    top: -100px;
    z-index: 1000;
    background: var(--accent);
    color: #ffffff;
    padding: 10px 16px;
    border-radius: 6px;
    font-size: 14px;
    font-weight: 600;
    text-decoration: none;
  }
  .skip-link:focus {
    top: 12px;
    outline: 3px solid #93c5fd;
    outline-offset: 2px;
  }
  a:focus-visible,
  .table-wrap:focus-visible,
  main:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }
  .container {
    max-width: 1100px;
    margin: 0 auto;
    padding: 32px 24px 64px;
  }
  header {
    background: #0f172a;
    color: #f8fafc;
    border-radius: 12px;
    padding: 28px 32px;
    margin-bottom: 24px;
  }
  header .eyebrow {
    font-size: 12px;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: #93c5fd;
    font-weight: 600;
  }
  header h1 {
    margin: 6px 0 10px;
    font-size: 26px;
    line-height: 1.2;
    overflow-wrap: anywhere;
  }
  header .meta {
    display: flex;
    flex-wrap: wrap;
    gap: 12px 18px;
    font-size: 13px;
    color: #cbd5e1;
  }
  header .meta span { overflow-wrap: anywhere; }
  .comparison-note {
    margin: 0 0 20px;
    font-size: 14px;
    color: var(--ink);
    overflow-wrap: anywhere;
  }
  section {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 22px 24px;
    margin-bottom: 20px;
  }
  section.kpi-section {
    background: transparent;
    border: none;
    border-radius: 0;
    padding: 0;
    margin-bottom: 24px;
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(200px, 100%), 1fr));
    gap: 16px;
    margin: 0;
    padding: 0;
  }
  .kpi {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 18px 20px;
    min-width: 0;
  }
  .kpi .label {
    font-size: 12px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
    font-weight: 600;
    margin: 0;
  }
  .kpi .value {
    font-size: 28px;
    font-weight: 700;
    margin: 4px 0 2px;
    overflow-wrap: anywhere;
  }
  .kpi .sub {
    font-size: 12px;
    color: var(--muted);
    margin: 0;
    overflow-wrap: anywhere;
  }
  h2 {
    margin: 0 0 14px;
    font-size: 18px;
    border-bottom: 1px solid var(--border);
    padding-bottom: 10px;
    overflow-wrap: anywhere;
  }
  .table-wrap {
    width: 100%;
    max-width: 100%;
    overflow-x: auto;
    -webkit-overflow-scrolling: touch;
    border-radius: 6px;
  }
  table {
    width: 100%;
    min-width: 600px;
    border-collapse: collapse;
    font-size: 13px;
  }
  th, td {
    text-align: left;
    padding: 10px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }
  thead th {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
    background: #f8fafc;
  }
  tbody th {
    font-weight: 600;
    font-size: 13px;
    color: var(--ink);
    background: transparent;
  }
  code {
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12px;
    background: var(--slate-bg);
    padding: 2px 5px;
    border-radius: 4px;
    overflow-wrap: anywhere;
    word-break: break-word;
  }
  p, li { overflow-wrap: anywhere; }
  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
  }
  .badge-upper { text-transform: uppercase; }
  .badge-green { background: var(--green-bg); color: var(--green); }
  .badge-amber { background: var(--amber-bg); color: var(--amber); }
  .badge-red { background: var(--red-bg); color: var(--red); }
  .badge-slate { background: var(--slate-bg); color: var(--muted); }
  .finding {
    border-left: 4px solid var(--border);
    padding: 10px 14px;
    margin-bottom: 12px;
    background: #f8fafc;
    border-radius: 0 6px 6px 0;
  }
  .finding.sev-critical, .finding.sev-high { border-left-color: var(--red); }
  .finding.sev-medium { border-left-color: var(--amber); }
  .finding.sev-low { border-left-color: var(--accent); }
  .finding-title {
    margin: 0 0 4px;
    font-weight: 700;
    font-size: 14px;
    line-height: 1.4;
    overflow-wrap: anywhere;
  }
  .finding p { margin: 4px 0; font-size: 13px; color: #334155; }
  .frameworks { font-size: 11px; color: var(--muted); margin-top: 4px; }
  .roadmap li { margin-bottom: 10px; font-size: 14px; }
  footer {
    text-align: center;
    font-size: 12px;
    color: var(--muted);
    margin-top: 28px;
    overflow-wrap: anywhere;
  }
  footer a { color: inherit; }
  @media (max-width: 600px) {
    .container { padding: 16px 12px 40px; }
    header { padding: 20px 16px; }
    header h1 { font-size: 20px; }
    section { padding: 16px; }
    .kpi { padding: 14px 16px; }
    .kpi .value { font-size: 22px; }
  }
  @media print {
    body { background: #fff; }
    .skip-link { display: none; }
    .container { max-width: 100%; padding: 0; }
    .table-wrap { overflow: visible; }
    table { min-width: 0; }
    header, section, .kpi { break-inside: avoid; box-shadow: none; }
  }
</style>
</head>
<body>
<a class="skip-link" href="#main-content">Skip to main content</a>
<div class="container">
  <header>
    {{template "header" .}}
  </header>

  <main id="main-content" tabindex="-1">
    {{template "main" .}}
  </main>

  <footer>
    Generated by {{.ToolLine}} (<a href="https://postquantumtest.io">postquantumtest.io</a>){{if .AuthorName}} &middot; {{.AuthorName}}{{end}} &middot; Print or save as PDF directly from your browser.
  </footer>
</div>
</body>
</html>
`

func mustParseReportTemplate(name string, funcs template.FuncMap, body string) *template.Template {
	t := template.Must(template.New(name).Funcs(funcs).Parse(reportBaseHTML))
	return template.Must(t.Parse(body))
}
