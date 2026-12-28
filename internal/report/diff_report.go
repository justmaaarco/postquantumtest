package report

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/justmaaarco/postquantumtest/internal/diff"
	"github.com/justmaaarco/postquantumtest/internal/scanner"
)

const defaultDiffTitle = "Post-Quantum TLS Snapshot Comparison"

func changeLabel(c diff.ChangeKind) string {
	if c == diff.ChangeRemediated {
		return "improved"
	}
	return string(c)
}

func scoreDelta(s diff.DiffSummary) string {
	if s.ScoreDelta == nil {
		return "n/a"
	}
	return fmt.Sprintf("%+d points", *s.ScoreDelta)
}

func pqcDelta(s diff.DiffSummary) string {
	if s.PQCPctDelta == nil {
		return "n/a"
	}
	return fmt.Sprintf("%+.1f pp", *s.PQCPctDelta)
}

// WriteDiffTable writes a terminal summary of before/after endpoint changes.
func WriteDiffTable(w io.Writer, d *diff.DiffReport, useColor bool) error {
	paint := func(code, text string) string {
		if !useColor {
			return text
		}
		return code + text + ansiReset
	}

	title := d.ReportTitle
	if title == "" {
		title = defaultDiffTitle
	}
	fmt.Fprintf(w, "\n%s\n", paint(ansiBold, title))
	if d.ClientName != "" {
		fmt.Fprintf(w, "Client: %s", d.ClientName)
		if d.AuthorName != "" {
			fmt.Fprintf(w, "  |  Prepared by: %s", d.AuthorName)
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "Baseline: %s (%s UTC)\n", emptyDash(d.BaselineFile), d.BaselineAt.UTC().Format("2006-01-02 15:04"))
	fmt.Fprintf(w, "Current:  %s (%s UTC)\n\n", emptyDash(d.CurrentFile), d.CurrentAt.UTC().Format("2006-01-02 15:04"))

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ENDPOINT\tCHANGE\tBEFORE\tAFTER\tSUMMARY")
	fmt.Fprintln(tw, "--------\t------\t------\t-----\t-------")

	for _, ch := range d.Changes {
		beforeDesc := "-"
		if ch.Before != nil {
			beforeDesc = fmt.Sprintf("%s (%s, %s)", ch.Before.Status, emptyDash(ch.Before.KeyExchange), ch.Before.Grade)
		}
		afterDesc := "-"
		if ch.After != nil {
			afterDesc = fmt.Sprintf("%s (%s, %s)", ch.After.Status, emptyDash(ch.After.KeyExchange), ch.After.Grade)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			ch.Address,
			colorChange(ch.Change, useColor),
			beforeDesc,
			afterDesc,
			ch.Summary,
		)
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	s := d.Summary
	fmt.Fprintf(w, "\n%s\n", paint(ansiBold, "Diff Summary"))
	fmt.Fprintf(w, "  Endpoints:       %d total (%d improved, %d regressed, %d changed, %d added, %d removed, %d unchanged, %d unknown)\n",
		s.TotalEndpoints, s.Remediated, s.Regressed, s.Changed, s.Added, s.Removed, s.Unchanged, s.Unknown)
	fmt.Fprintf(w, "  PQC Ready:       %d (%.1f%%) -> %d (%.1f%%) [delta %s, %d upgrades, %d regressions]\n",
		s.BaselinePQCReady, s.BaselinePQCPct, s.CurrentPQCReady, s.CurrentPQCPct, pqcDelta(s), s.PQCUpgrades, s.PQCRegressions)
	fmt.Fprintf(w, "  Overall Score:   %d -> %d (delta %s)\n", s.BaselineScore, s.CurrentScore, scoreDelta(s))
	fmt.Fprintf(w, "  Hybrid intolerance no longer observed on %d endpoint(s)\n", s.IntoleranceResolved)
	fmt.Fprintln(w, d.ComparisonNote)
	if d.BaselineSHA256 != "" || d.CurrentSHA256 != "" {
		fmt.Fprintf(w, "  Baseline SHA256: %s\n", emptyDash(d.BaselineSHA256))
		fmt.Fprintf(w, "  Current SHA256:  %s\n", emptyDash(d.CurrentSHA256))
	}
	fmt.Fprintln(w)
	return nil
}

func colorChange(c diff.ChangeKind, useColor bool) string {
	label := changeLabel(c)
	if !useColor {
		return label
	}
	switch c {
	case diff.ChangeRemediated:
		return ansiGreen + label + ansiReset
	case diff.ChangeRegressed:
		return ansiRed + label + ansiReset
	case diff.ChangeChanged, diff.ChangeUnknown:
		return ansiYellow + label + ansiReset
	default:
		return ansiDim + label + ansiReset
	}
}

// WriteDiffJSON writes the DiffReport as indented JSON.
func WriteDiffJSON(w io.Writer, d *diff.DiffReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(d)
}

// WriteDiffMarkdown renders a snapshot comparison in Markdown.
func WriteDiffMarkdown(w io.Writer, d *diff.DiffReport) error {
	title := d.ReportTitle
	if title == "" {
		title = defaultDiffTitle
	}

	fmt.Fprintf(w, "# %s\n\n", mdText(title))
	if d.ClientName != "" {
		fmt.Fprintf(w, "**Client:** %s  \n", mdText(d.ClientName))
	}
	if d.AuthorName != "" {
		fmt.Fprintf(w, "**Prepared by:** %s  \n", mdText(d.AuthorName))
	}
	fmt.Fprintf(w, "**Generated:** %s UTC  \n", d.GeneratedAt.UTC().Format("2006-01-02 15:04"))
	fmt.Fprintf(w, "**Baseline Snapshot:** %s UTC", d.BaselineAt.UTC().Format("2006-01-02 15:04"))
	if d.BaselineVantage != "" {
		fmt.Fprintf(w, " (vantage: `%s`)", mdText(d.BaselineVantage))
	}
	fmt.Fprint(w, "  \n")
	fmt.Fprintf(w, "**Current Snapshot:** %s UTC", d.CurrentAt.UTC().Format("2006-01-02 15:04"))
	if d.CurrentVantage != "" {
		fmt.Fprintf(w, " (vantage: `%s`)", mdText(d.CurrentVantage))
	}
	fmt.Fprint(w, "  \n")
	fmt.Fprintf(w, "**Scanner:** %s %s ([postquantumtest.io](https://postquantumtest.io))\n\n", d.ToolName, d.ToolVersion)

	s := d.Summary
	fmt.Fprintf(w, "## Comparison Summary\n\n%s\n\n", mdText(d.ComparisonNote))
	fmt.Fprintf(w, "| Metric | Baseline | Current | Delta |\n|---|---|---|---|\n")
	fmt.Fprintf(w, "| **Overall Readiness Score** | %d / 100 | %d / 100 | **%s** |\n", s.BaselineScore, s.CurrentScore, scoreDelta(s))
	fmt.Fprintf(w, "| **PQC Hybrid Ready** | %d (%.1f%%) | %d (%.1f%%) | **%s** |\n", s.BaselinePQCReady, s.BaselinePQCPct, s.CurrentPQCReady, s.CurrentPQCPct, pqcDelta(s))
	fmt.Fprintf(w, "| **PQC Upgrades / Regressions** | — | %d upgraded / %d regressed | — |\n", s.PQCUpgrades, s.PQCRegressions)
	fmt.Fprintf(w, "| **Hybrid Intolerance No Longer Observed** | — | %d endpoint(s) | — |\n", s.IntoleranceResolved)
	fmt.Fprintf(w, "| **Endpoint Changes** | — | %d improved, %d regressed, %d changed, %d added, %d removed, %d unchanged, %d unknown | — |\n\n",
		s.Remediated, s.Regressed, s.Changed, s.Added, s.Removed, s.Unchanged, s.Unknown)

	fmt.Fprintf(w, "## Endpoint Before / After Comparison\n\n")
	fmt.Fprintf(w, "| Endpoint | Outcome | Before | After | Summary |\n")
	fmt.Fprintf(w, "|---|---|---|---|---|\n")
	for _, ch := range d.Changes {
		beforeStr := "—"
		if ch.Before != nil {
			beforeStr = fmt.Sprintf("`%s` / `%s` (**%s**)", ch.Before.Status, emptyDash(ch.Before.KeyExchange), ch.Before.Grade)
		}
		afterStr := "—"
		if ch.After != nil {
			afterStr = fmt.Sprintf("`%s` / `%s` (**%s**)", ch.After.Status, emptyDash(ch.After.KeyExchange), ch.After.Grade)
		}
		fmt.Fprintf(w, "| `%s` | **%s** | %s | %s | %s |\n",
			mdEscape(ch.Address),
			changeLabel(ch.Change),
			beforeStr,
			afterStr,
			mdText(ch.Summary),
		)
	}
	fmt.Fprintln(w)

	fmt.Fprintf(w, "## Cryptographic Snapshot Integrity (SHA-256)\n\n")
	if d.BaselineFile != "" || d.BaselineSHA256 != "" {
		fmt.Fprintf(w, "- **Baseline (`%s`):** `%s`\n", mdText(d.BaselineFile), emptyDash(d.BaselineSHA256))
	}
	if d.CurrentFile != "" || d.CurrentSHA256 != "" {
		fmt.Fprintf(w, "- **Current (`%s`):** `%s`\n", mdText(d.CurrentFile), emptyDash(d.CurrentSHA256))
	}
	fmt.Fprintln(w)
	return nil
}

type diffHTMLData struct {
	Title       string
	ClientName  string
	AuthorName  string
	GeneratedAt string
	BaselineAt  string
	CurrentAt   string
	ToolLine    string
	Diff        *diff.DiffReport
	ScoreDelta  string
	PQCPctDelta string
}

var diffHTMLTemplate = template.Must(template.New("diff").Funcs(template.FuncMap{
	"changeClass": changeCSSClass,
	"changeLabel": changeLabel,
	"endpointSnapshot": func(r *scanner.EndpointResult) string {
		if r == nil {
			return "—"
		}
		kex := r.KeyExchange
		if kex == "" {
			kex = "n/a"
		}
		return fmt.Sprintf("%s · %s · Grade %s", r.Status, kex, r.Grade)
	},
	"join":      strings.Join,
	"emptyDash": emptyDash,
}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{{.Title}}{{if .ClientName}} - {{.ClientName}}{{end}}</title>
<style>
  :root {
    --bg: #f8fafc; --card: #ffffff; --ink: #0f172a; --muted: #475569;
    --border: #e2e8f0; --green: #15803d; --green-bg: #dcfce7;
    --amber: #b45309; --amber-bg: #fef3c7; --red: #b91c1c; --red-bg: #fee2e2;
    --slate-bg: #f1f5f9;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Helvetica, Arial, sans-serif; background: var(--bg); color: var(--ink); line-height: 1.5; }
  .container { max-width: 1100px; margin: 0 auto; padding: 32px 24px 64px; }
  header { background: #0f172a; color: #f8fafc; border-radius: 12px; padding: 28px 32px; margin-bottom: 24px; }
  header .eyebrow { font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em; color: #93c5fd; font-weight: 600; }
  header h1 { margin: 6px 0 10px; font-size: 26px; line-height: 1.2; }
  header .meta { display: flex; flex-wrap: wrap; gap: 18px; font-size: 13px; color: #cbd5e1; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 24px; }
  .kpi { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px; }
  .kpi .label { font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); font-weight: 600; }
  .kpi .value { font-size: 28px; font-weight: 700; margin: 4px 0 2px; }
  .kpi .sub { font-size: 12px; color: var(--muted); }
  section { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 22px 24px; margin-bottom: 20px; }
  h2 { margin: 0 0 14px; font-size: 18px; border-bottom: 1px solid var(--border); padding-bottom: 10px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); background: #f8fafc; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; background: var(--slate-bg); padding: 2px 5px; border-radius: 4px; word-break: break-all; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; text-transform: uppercase; }
  .badge-green { background: var(--green-bg); color: var(--green); }
  .badge-amber { background: var(--amber-bg); color: var(--amber); }
  .badge-red { background: var(--red-bg); color: var(--red); }
  .badge-slate { background: var(--slate-bg); color: var(--muted); }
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
    <div class="eyebrow">Before / After Post-Quantum TLS Observations</div>
    <h1>{{.Title}}</h1>
    <div class="meta">
      {{if .ClientName}}<span><strong>Client:</strong> {{.ClientName}}</span>{{end}}
      {{if .AuthorName}}<span><strong>Prepared by:</strong> {{.AuthorName}}</span>{{end}}
      <span><strong>Baseline:</strong> {{.BaselineAt}} UTC{{if .Diff.BaselineVantage}} ({{.Diff.BaselineVantage}}){{end}}</span>
      <span><strong>Current:</strong> {{.CurrentAt}} UTC{{if .Diff.CurrentVantage}} ({{.Diff.CurrentVantage}}){{end}}</span>
      <span><strong>Engine:</strong> {{.ToolLine}}</span>
    </div>
  </header>

  <p>{{.Diff.ComparisonNote}}</p>
  <div class="grid">
    <div class="kpi">
      <div class="label">Readiness Score</div>
      <div class="value">{{.Diff.Summary.BaselineScore}} &rarr; {{.Diff.Summary.CurrentScore}}</div>
      <div class="sub">Delta: {{.ScoreDelta}}</div>
    </div>
    <div class="kpi">
      <div class="label">PQC Hybrid Ready</div>
      <div class="value">{{printf "%.1f%%" .Diff.Summary.BaselinePQCPct}} &rarr; {{printf "%.1f%%" .Diff.Summary.CurrentPQCPct}}</div>
      <div class="sub">Delta: {{.PQCPctDelta}} ({{.Diff.Summary.PQCUpgrades}} upgraded, {{.Diff.Summary.PQCRegressions}} regressed)</div>
    </div>
    <div class="kpi">
      <div class="label">Observed Improvements</div>
      <div class="value">{{.Diff.Summary.Remediated}}</div>
      <div class="sub">Hybrid intolerance no longer observed on {{.Diff.Summary.IntoleranceResolved}} endpoint(s)</div>
    </div>
    <div class="kpi">
      <div class="label">Snapshot Coverage</div>
      <div class="value">{{.Diff.Summary.Matched}} matched</div>
      <div class="sub">{{.Diff.Summary.Unknown}} unknown &middot; {{.Diff.Summary.Added}} added &middot; {{.Diff.Summary.Removed}} removed &middot; {{.Diff.Summary.Unchanged}} unchanged</div>
    </div>
  </div>

  <section>
    <h2>Endpoint Comparison</h2>
    <table>
      <thead>
        <tr>
          <th>Endpoint</th>
          <th>Outcome</th>
          <th>Before</th>
          <th>After</th>
          <th>Details</th>
        </tr>
      </thead>
      <tbody>
        {{range .Diff.Changes}}
        <tr>
          <td><code>{{.Address}}</code></td>
          <td><span class="badge {{changeClass .Change}}">{{changeLabel .Change}}</span></td>
          <td>{{endpointSnapshot .Before}}</td>
          <td>{{endpointSnapshot .After}}</td>
          <td>
            {{.Summary}}
            {{if .ResolvedFindings}}<div><strong>No longer observed:</strong> <code>{{join .ResolvedFindings ", "}}</code></div>{{end}}
            {{if .NewFindings}}<div><strong>New:</strong> <code>{{join .NewFindings ", "}}</code></div>{{end}}
          </td>
        </tr>
        {{end}}
      </tbody>
    </table>
  </section>

  <section>
    <h2>Evidence Integrity (SHA-256)</h2>
    <p><strong>Generated:</strong> {{.GeneratedAt}} UTC</p>
    <p><strong>Baseline ({{emptyDash .Diff.BaselineFile}}):</strong> <code>{{emptyDash .Diff.BaselineSHA256}}</code></p>
    <p><strong>Current ({{emptyDash .Diff.CurrentFile}}):</strong> <code>{{emptyDash .Diff.CurrentSHA256}}</code></p>
  </section>

  <footer>
    Generated by {{.ToolLine}} (<a href="https://postquantumtest.io" style="color:inherit;">postquantumtest.io</a>){{if .AuthorName}} &middot; {{.AuthorName}}{{end}} &middot; Print or save as PDF directly from your browser.
  </footer>
</div>
</body>
</html>
`))

// WriteDiffHTML writes a self-contained, print-to-PDF HTML snapshot comparison.
func WriteDiffHTML(w io.Writer, d *diff.DiffReport) error {
	title := d.ReportTitle
	if title == "" {
		title = defaultDiffTitle
	}
	data := diffHTMLData{
		Title:       title,
		ClientName:  d.ClientName,
		AuthorName:  d.AuthorName,
		GeneratedAt: d.GeneratedAt.UTC().Format("2006-01-02 15:04"),
		BaselineAt:  d.BaselineAt.UTC().Format("2006-01-02 15:04"),
		CurrentAt:   d.CurrentAt.UTC().Format("2006-01-02 15:04"),
		ToolLine:    fmt.Sprintf("%s %s", d.ToolName, d.ToolVersion),
		Diff:        d,
		ScoreDelta:  scoreDelta(d.Summary),
		PQCPctDelta: pqcDelta(d.Summary),
	}
	return diffHTMLTemplate.Execute(w, data)
}

func copySnapshotFile(srcPath, dstPath, knownDigest string) (string, error) {
	src, err := os.Open(srcPath) // #nosec G304 -- caller provides snapshot path
	if err != nil {
		return "", err
	}
	defer src.Close()

	srcInfo, err := src.Stat()
	if err != nil {
		return "", err
	}
	if dstInfo, err := os.Stat(dstPath); err == nil && os.SameFile(srcInfo, dstInfo) {
		if knownDigest != "" {
			return knownDigest, nil
		}
		h := sha256.New()
		if _, err := io.Copy(h, src); err != nil {
			return "", err
		}
		return hex.EncodeToString(h.Sum(nil)), nil
	}

	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640) // #nosec G304 -- fixed artifact filename under dir
	if err != nil {
		return "", err
	}

	bw := bufio.NewWriter(dst)
	var h hash.Hash
	var w io.Writer = bw
	if knownDigest == "" {
		h = sha256.New()
		w = io.MultiWriter(bw, h)
	}

	if _, err := io.Copy(w, src); err != nil {
		_ = dst.Close()
		return "", err
	}
	if err := bw.Flush(); err != nil {
		_ = dst.Close()
		return "", err
	}
	if err := dst.Close(); err != nil {
		return "", err
	}

	if h != nil {
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	return knownDigest, nil
}

// WriteEvidenceBundle writes a before/after snapshot bundle into dir:
// baseline.json, current.json (verbatim copies), diff.json, diff.md, diff.html, and SHA256SUMS.txt.
func WriteEvidenceBundle(dir, baselinePath, currentPath string, d *diff.DiffReport) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}

	digests := make(map[string]string, 5)

	var err error
	if digests["baseline.json"], err = copySnapshotFile(baselinePath, filepath.Join(dir, "baseline.json"), d.BaselineSHA256); err != nil {
		return err
	}
	if digests["current.json"], err = copySnapshotFile(currentPath, filepath.Join(dir, "current.json"), d.CurrentSHA256); err != nil {
		return err
	}

	writeArtifact := func(name string, fn func(io.Writer) error) (string, error) {
		f, err := os.Create(filepath.Join(dir, name)) // #nosec G304 -- fixed artifact filename under dir
		if err != nil {
			return "", err
		}
		bw := bufio.NewWriter(f)
		h := sha256.New()
		if err := fn(io.MultiWriter(bw, h)); err != nil {
			_ = f.Close()
			return "", err
		}
		if err := bw.Flush(); err != nil {
			_ = f.Close()
			return "", err
		}
		if err := f.Close(); err != nil {
			return "", err
		}
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	if digests["diff.json"], err = writeArtifact("diff.json", func(w io.Writer) error { return WriteDiffJSON(w, d) }); err != nil {
		return err
	}
	if digests["diff.md"], err = writeArtifact("diff.md", func(w io.Writer) error { return WriteDiffMarkdown(w, d) }); err != nil {
		return err
	}
	if digests["diff.html"], err = writeArtifact("diff.html", func(w io.Writer) error { return WriteDiffHTML(w, d) }); err != nil {
		return err
	}

	artifacts := []string{"baseline.json", "current.json", "diff.html", "diff.json", "diff.md"}
	sort.Strings(artifacts)
	var manifest strings.Builder
	for _, name := range artifacts {
		fmt.Fprintf(&manifest, "%s  %s\n", digests[name], name)
	}
	return os.WriteFile(filepath.Join(dir, "SHA256SUMS.txt"), []byte(manifest.String()), 0o640)
}

func changeCSSClass(c diff.ChangeKind) string {
	switch c {
	case diff.ChangeRemediated:
		return "badge-green"
	case diff.ChangeRegressed:
		return "badge-red"
	case diff.ChangeChanged, diff.ChangeUnknown:
		return "badge-amber"
	default:
		return "badge-slate"
	}
}
