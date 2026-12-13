package diff

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/justmaaarco/postquantumtest/internal/scanner"
)

// SchemaVersion identifies the diff JSON output format version.
const SchemaVersion = "1.1.0"

// ChangeKind classifies how an endpoint changed between baseline and current scans.
type ChangeKind string

const (
	// Keep the original wire label for observed improvement. A diff cannot establish its cause.
	ChangeRemediated ChangeKind = "remediated"
	ChangeRegressed  ChangeKind = "regressed"
	ChangeChanged    ChangeKind = "changed"
	ChangeUnchanged  ChangeKind = "unchanged"
	ChangeUnknown    ChangeKind = "unknown"
	ChangeAdded      ChangeKind = "added"
	ChangeRemoved    ChangeKind = "removed"
)

// Options configures report comparison metadata.
type Options struct {
	ToolName       string
	ToolVersion    string
	ClientName     string
	AuthorName     string
	ReportTitle    string
	BaselineFile   string
	CurrentFile    string
	BaselineSHA256 string
	CurrentSHA256  string
	Now            func() time.Time
}

// EndpointDiff describes the before/after state of a single endpoint.
type EndpointDiff struct {
	Address             string                  `json:"address"`
	Host                string                  `json:"host,omitempty"`
	Port                string                  `json:"port,omitempty"`
	Change              ChangeKind              `json:"change"`
	Summary             string                  `json:"summary"`
	Before              *scanner.EndpointResult `json:"before,omitempty"`
	After               *scanner.EndpointResult `json:"after,omitempty"`
	ResolvedFindings    []string                `json:"resolved_findings,omitempty"`
	NewFindings         []string                `json:"new_findings,omitempty"`
	PQCUpgraded         bool                    `json:"pqc_upgraded,omitempty"`
	PQCRegressed        bool                    `json:"pqc_regressed,omitempty"`
	IntoleranceResolved bool                    `json:"intolerance_resolved,omitempty"`
}

// DiffSummary aggregates counts and deltas across two scan snapshots.
type DiffSummary struct {
	TotalEndpoints      int      `json:"total_endpoints"`
	Matched             int      `json:"matched"`
	Remediated          int      `json:"remediated"`
	Regressed           int      `json:"regressed"`
	Changed             int      `json:"changed"`
	Unchanged           int      `json:"unchanged"`
	Unknown             int      `json:"unknown"`
	Added               int      `json:"added"`
	Removed             int      `json:"removed"`
	PQCUpgrades         int      `json:"pqc_upgrades"`
	PQCRegressions      int      `json:"pqc_regressions"`
	IntoleranceResolved int      `json:"intolerance_resolved"`
	BaselinePQCReady    int      `json:"baseline_pqc_ready"`
	CurrentPQCReady     int      `json:"current_pqc_ready"`
	BaselinePQCPct      float64  `json:"baseline_pqc_pct"`
	CurrentPQCPct       float64  `json:"current_pqc_pct"`
	PQCPctDelta         *float64 `json:"pqc_pct_delta"`
	BaselineScore       int      `json:"baseline_score"`
	CurrentScore        int      `json:"current_score"`
	ScoreDelta          *int     `json:"score_delta"`
}

// DiffReport describes observed differences between two snapshots.
type DiffReport struct {
	SchemaVersion   string         `json:"schema_version"`
	ToolName        string         `json:"tool_name"`
	ToolVersion     string         `json:"tool_version"`
	GeneratedAt     time.Time      `json:"generated_at"`
	ClientName      string         `json:"client_name,omitempty"`
	AuthorName      string         `json:"author_name,omitempty"`
	ReportTitle     string         `json:"report_title,omitempty"`
	BaselineFile    string         `json:"baseline_file,omitempty"`
	CurrentFile     string         `json:"current_file,omitempty"`
	BaselineSHA256  string         `json:"baseline_sha256,omitempty"`
	CurrentSHA256   string         `json:"current_sha256,omitempty"`
	BaselineAt      time.Time      `json:"baseline_at"`
	CurrentAt       time.Time      `json:"current_at"`
	BaselineVantage string         `json:"baseline_vantage,omitempty"`
	CurrentVantage  string         `json:"current_vantage,omitempty"`
	ComparisonNote  string         `json:"comparison_note"`
	Summary         DiffSummary    `json:"summary"`
	Changes         []EndpointDiff `json:"changes"`
}

// LoadReport reads a ScanReport JSON file, computes its SHA-256 hex digest over the raw file bytes,
// and decodes it.
func LoadReport(path string) (*scanner.ScanReport, string, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- the user selects which report files to compare
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])

	var rep scanner.ScanReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, "", fmt.Errorf("decode %s: %w", path, err)
	}
	return &rep, digest, nil
}

// Compare computes a deterministic before/after diff between two ScanReports.
func Compare(baseline, current *scanner.ScanReport, opts Options) *DiffReport {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.ToolName == "" {
		opts.ToolName = "postquantumtestio"
	}
	client := opts.ClientName
	if client == "" && current != nil {
		client = current.ClientName
	}
	if client == "" && baseline != nil {
		client = baseline.ClientName
	}
	author := opts.AuthorName
	if author == "" && current != nil {
		author = current.AuthorName
	}
	if author == "" && baseline != nil {
		author = baseline.AuthorName
	}

	dr := &DiffReport{
		SchemaVersion:  SchemaVersion,
		ToolName:       opts.ToolName,
		ToolVersion:    opts.ToolVersion,
		GeneratedAt:    opts.Now().UTC(),
		ClientName:     client,
		AuthorName:     author,
		ReportTitle:    opts.ReportTitle,
		BaselineFile:   filepath.Base(opts.BaselineFile),
		CurrentFile:    filepath.Base(opts.CurrentFile),
		BaselineSHA256: opts.BaselineSHA256,
		CurrentSHA256:  opts.CurrentSHA256,
	}
	if baseline != nil {
		dr.BaselineAt = baseline.CompletedAt
		dr.BaselineVantage = baseline.Vantage
		dr.Summary.BaselinePQCReady = baseline.Summary.PQCReady
		dr.Summary.BaselinePQCPct = baseline.Summary.PQCReadinessPct
		dr.Summary.BaselineScore = baseline.Summary.OverallReadinessScore
	}
	if current != nil {
		dr.CurrentAt = current.CompletedAt
		dr.CurrentVantage = current.Vantage
		dr.Summary.CurrentPQCReady = current.Summary.PQCReady
		dr.Summary.CurrentPQCPct = current.Summary.PQCReadinessPct
		dr.Summary.CurrentScore = current.Summary.OverallReadinessScore
	}
	dr.ComparisonNote = "Changes describe observations only. They do not establish who made a change or what caused it."
	mismatch := comparisonMismatch(baseline, current)
	if mismatch != "" {
		dr.ComparisonNote += " " + mismatch
	} else if baseline.SchemaVersion == "" || baseline.Vantage == "" || baseline.MethodologyVersion == "" || len(baseline.OfferedPQCGroups) == 0 ||
		baseline.GoVersion == "" || baseline.ToolName == "" || baseline.ToolVersion == "" {
		dr.ComparisonNote += " Both snapshots omit some measurement metadata. Comparability is unverified."
	}

	// An ambiguous address cannot safely use the last row as a representative.
	ambiguous := make(map[string]bool)
	index := func(report *scanner.ScanReport) map[string]scanner.EndpointResult {
		rows := make(map[string]scanner.EndpointResult)
		if report != nil {
			for _, r := range report.Results {
				k := endpointKey(r)
				if _, ok := rows[k]; ok || strings.TrimSpace(k) == "" {
					ambiguous[k] = true
				}
				rows[k] = r
			}
		}
		return rows
	}
	baseMap, currMap := index(baseline), index(current)
	for key := range ambiguous {
		_, inBase := baseMap[key]
		_, inCurrent := currMap[key]
		if inBase && inCurrent {
			dr.Summary.Matched++
		}
		dr.Changes = append(dr.Changes, EndpointDiff{
			Address: key, Change: ChangeUnknown,
			Summary: "Unknown outcome. Missing or duplicate address key. Review all original rows.",
		})
		delete(baseMap, key)
		delete(currMap, key)
	}

	seen := map[string]bool{}
	for key, after := range currMap {
		seen[key] = true
		afterCopy := after
		if before, ok := baseMap[key]; ok {
			beforeCopy := before
			ed := diffMatched(&beforeCopy, &afterCopy, mismatch)
			dr.Changes = append(dr.Changes, ed)
			dr.Summary.Matched++
		} else {
			dr.Changes = append(dr.Changes, EndpointDiff{
				Address: key,
				Host:    after.Host,
				Port:    after.Port,
				Change:  ChangeAdded,
				Summary: fmt.Sprintf("Added endpoint (%s, Grade %s, %s)", after.Status, after.Grade, emptyVal(after.KeyExchange, "n/a")),
				After:   &afterCopy,
			})
			dr.Summary.Added++
		}
	}

	for key, before := range baseMap {
		if seen[key] {
			continue
		}
		beforeCopy := before
		dr.Changes = append(dr.Changes, EndpointDiff{
			Address: key,
			Host:    before.Host,
			Port:    before.Port,
			Change:  ChangeRemoved,
			Summary: fmt.Sprintf("Removed endpoint (was %s, Grade %s)", before.Status, before.Grade),
			Before:  &beforeCopy,
		})
		dr.Summary.Removed++
	}

	for _, ch := range dr.Changes {
		switch ch.Change {
		case ChangeRemediated:
			dr.Summary.Remediated++
		case ChangeRegressed:
			dr.Summary.Regressed++
		case ChangeChanged:
			dr.Summary.Changed++
		case ChangeUnchanged:
			dr.Summary.Unchanged++
		case ChangeUnknown:
			dr.Summary.Unknown++
		}
		if ch.PQCUpgraded {
			dr.Summary.PQCUpgrades++
		}
		if ch.PQCRegressed {
			dr.Summary.PQCRegressions++
		}
		if ch.IntoleranceResolved {
			dr.Summary.IntoleranceResolved++
		}
	}
	dr.Summary.TotalEndpoints = len(dr.Changes)
	// The source summaries cover whole snapshots. Only subtract them for the same
	// non-empty population of observed pairs. A missing delta is different from zero.
	s := &dr.Summary
	if s.Matched > 0 && s.Unknown == 0 && s.Added == 0 && s.Removed == 0 {
		s.PQCPctDelta = new(math.Round((s.CurrentPQCPct-s.BaselinePQCPct)*10) / 10)
		s.ScoreDelta = new(s.CurrentScore - s.BaselineScore)
	} else {
		dr.ComparisonNote += " Snapshot totals are descriptive. Deltas require the same nonempty set of comparable endpoints."
	}

	sort.Slice(dr.Changes, func(i, j int) bool {
		oi, oj := changeOrder(dr.Changes[i].Change), changeOrder(dr.Changes[j].Change)
		if oi != oj {
			return oi < oj
		}
		return dr.Changes[i].Address < dr.Changes[j].Address
	})

	return dr
}

func comparisonMismatch(before, after *scanner.ScanReport) string {
	if before == nil || after == nil {
		return "A snapshot is missing."
	}
	var fields []string
	if before.SchemaVersion != after.SchemaVersion {
		fields = append(fields, "report schema")
	}
	if before.Vantage != after.Vantage {
		fields = append(fields, "vantage")
	}
	if before.ToolName != after.ToolName || before.ToolVersion != after.ToolVersion {
		fields = append(fields, "scanner name or version")
	}
	if before.GoVersion != after.GoVersion {
		fields = append(fields, "Go version")
	}
	if before.MethodologyVersion != after.MethodologyVersion {
		fields = append(fields, "methodology version")
	}
	if !slices.Equal(before.OfferedPQCGroups, after.OfferedPQCGroups) {
		fields = append(fields, "ordered PQC groups")
	}
	if len(fields) > 0 {
		return "Snapshots differ in " + strings.Join(fields, ", ") + ". Matched outcomes are unknown."
	}
	return ""
}

func diffMatched(before, after *scanner.EndpointResult, mismatch string) EndpointDiff {
	ed := EndpointDiff{
		Address: endpointKey(*after),
		Host:    after.Host,
		Port:    after.Port,
		Before:  before,
		After:   after,
	}
	bStatus, aStatus := statusRank(before.Status), statusRank(after.Status)
	if bStatus == 0 || aStatus == 0 || mismatch != "" {
		ed.Change = ChangeUnknown
		ed.Summary = "Unknown outcome. Measurement settings differ."
		if bStatus == 0 || aStatus == 0 {
			ed.Summary = fmt.Sprintf("Unknown outcome (%s -> %s). Both observations need a recognized, reachable status.",
				emptyVal(string(before.Status), "missing"), emptyVal(string(after.Status), "missing"))
		}
		return ed
	}

	if (before.Input != "" || after.Input != "") && !strings.EqualFold(before.Input, after.Input) {
		ed.Change, ed.Summary = ChangeUnknown, "Unknown outcome. The original service inputs differ."
		return ed
	}
	for _, r := range []*scanner.EndpointResult{before, after} {
		if r.Status == scanner.StatusIntolerant || r.HybridClientHelloIntolerant || r.Error != "" ||
			(r.BrowserProbe != nil && (!r.BrowserProbe.Succeeded || r.BrowserProbe.Error != "" || r.BrowserProbe.FailureKind != "")) {
			ed.Change, ed.Summary = ChangeUnknown, "Unknown outcome. A failed mixed offer or fallback cannot establish a comparable negotiation."
			return ed
		}
	}

	resolved, newF := diffFindings(before.Findings, after.Findings)
	bGrade, aGrade := gradeRank(before.Grade), gradeRank(after.Grade)

	var change ChangeKind
	switch {
	case aStatus > bStatus || (aStatus == bStatus && (aGrade > bGrade || (len(resolved) > 0 && len(newF) == 0))):
		change = ChangeRemediated
	case aStatus < bStatus || (aStatus == bStatus && (aGrade < bGrade || (len(newF) > 0 && len(resolved) == 0))):
		change = ChangeRegressed
	case before.Status != after.Status ||
		before.Grade != after.Grade ||
		before.TLSVersion != after.TLSVersion ||
		before.KeyExchange != after.KeyExchange ||
		before.ForcedPQCKeyExchange != after.ForcedPQCKeyExchange ||
		before.HybridClientHelloIntolerant != after.HybridClientHelloIntolerant ||
		len(resolved) > 0 || len(newF) > 0:
		change = ChangeChanged
	default:
		change = ChangeUnchanged
	}

	ed.Change = change
	ed.Summary = buildSummaryLine(change, before, after, resolved, newF)
	ed.ResolvedFindings = resolved
	ed.NewFindings = newF
	ed.PQCUpgraded = before.Status != scanner.StatusPQCReady && after.Status == scanner.StatusPQCReady
	ed.PQCRegressed = before.Status == scanner.StatusPQCReady && after.Status != scanner.StatusPQCReady
	ed.IntoleranceResolved = before.HybridClientHelloIntolerant && !after.HybridClientHelloIntolerant
	return ed
}

func buildSummaryLine(change ChangeKind, before, after *scanner.EndpointResult, resolved, newF []string) string {
	if change == ChangeUnchanged {
		return fmt.Sprintf("Unchanged (%s, %s, Grade %s)", after.Status, emptyVal(after.KeyExchange, "n/a"), after.Grade)
	}
	var parts []string
	if before.Status != after.Status || before.KeyExchange != after.KeyExchange {
		verb := "Changed"
		switch change {
		case ChangeRemediated:
			verb = "Observed improvement"
		case ChangeRegressed:
			verb = "Regressed"
		}
		parts = append(parts, fmt.Sprintf("%s from %s (%s) to %s (%s)",
			verb,
			before.Status, emptyVal(before.KeyExchange, "n/a"),
			after.Status, emptyVal(after.KeyExchange, "n/a"),
		))
	} else if before.TLSVersion != after.TLSVersion {
		parts = append(parts, fmt.Sprintf("TLS %s -> %s", emptyVal(before.TLSVersion, "n/a"), emptyVal(after.TLSVersion, "n/a")))
	}
	if before.Grade != after.Grade {
		parts = append(parts, fmt.Sprintf("Grade %s -> %s", before.Grade, after.Grade))
	}
	if len(resolved) > 0 {
		parts = append(parts, fmt.Sprintf("no longer observed: %s", strings.Join(resolved, ", ")))
	}
	if len(newF) > 0 {
		parts = append(parts, fmt.Sprintf("new: %s", strings.Join(newF, ", ")))
	}
	if len(parts) == 0 {
		return fmt.Sprintf("Updated (%s, Grade %s)", after.Status, after.Grade)
	}
	return strings.Join(parts, "; ")
}

func diffFindings(before, after []scanner.Finding) (resolved, newF []string) {
	bSet := map[string]bool{}
	for _, f := range before {
		bSet[f.Code] = true
	}
	aSet := map[string]bool{}
	for _, f := range after {
		aSet[f.Code] = true
	}
	for code := range bSet {
		if !aSet[code] {
			resolved = append(resolved, code)
		}
	}
	for code := range aSet {
		if !bSet[code] {
			newF = append(newF, code)
		}
	}
	sort.Strings(resolved)
	sort.Strings(newF)
	return resolved, newF
}

func endpointKey(r scanner.EndpointResult) string {
	if r.Address != "" {
		return strings.ToLower(r.Address)
	}
	if r.Host != "" && r.Port != "" {
		return strings.ToLower(r.Host + ":" + r.Port)
	}
	return strings.ToLower(r.Input)
}

func statusRank(s scanner.Status) int {
	switch s {
	case scanner.StatusPQCReady:
		return 5
	case scanner.StatusPQCForced:
		return 4
	case scanner.StatusClassicalOnly:
		return 3
	case scanner.StatusLegacyTLS:
		return 2
	case scanner.StatusIntolerant:
		return 1
	default:
		return 0
	}
}

func gradeRank(g string) int {
	switch g {
	case "A":
		return 5
	case "B":
		return 4
	case "C":
		return 3
	case "D":
		return 2
	case "F":
		return 1
	default:
		return 0
	}
}

func changeOrder(c ChangeKind) int {
	switch c {
	case ChangeRemediated:
		return 0
	case ChangeRegressed:
		return 1
	case ChangeChanged:
		return 2
	case ChangeUnknown:
		return 3
	case ChangeAdded:
		return 4
	case ChangeRemoved:
		return 5
	default:
		return 6
	}
}

func emptyVal(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}
