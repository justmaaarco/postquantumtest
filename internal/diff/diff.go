package diff

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/justmaaarco/postquantumtest/internal/scanner"
)

// SchemaVersion identifies the diff JSON output format version.
const SchemaVersion = "1.0.0"

// ChangeKind classifies how an endpoint changed between baseline and current scans.
type ChangeKind string

const (
	ChangeRemediated ChangeKind = "remediated"
	ChangeRegressed  ChangeKind = "regressed"
	ChangeChanged    ChangeKind = "changed"
	ChangeUnchanged  ChangeKind = "unchanged"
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
	TotalEndpoints      int     `json:"total_endpoints"`
	Matched             int     `json:"matched"`
	Remediated          int     `json:"remediated"`
	Regressed           int     `json:"regressed"`
	Changed             int     `json:"changed"`
	Unchanged           int     `json:"unchanged"`
	Added               int     `json:"added"`
	Removed             int     `json:"removed"`
	PQCUpgrades         int     `json:"pqc_upgrades"`
	PQCRegressions      int     `json:"pqc_regressions"`
	IntoleranceResolved int     `json:"intolerance_resolved"`
	BaselinePQCReady    int     `json:"baseline_pqc_ready"`
	CurrentPQCReady     int     `json:"current_pqc_ready"`
	BaselinePQCPct      float64 `json:"baseline_pqc_pct"`
	CurrentPQCPct       float64 `json:"current_pqc_pct"`
	PQCPctDelta         float64 `json:"pqc_pct_delta"`
	BaselineScore       int     `json:"baseline_score"`
	CurrentScore        int     `json:"current_score"`
	ScoreDelta          int     `json:"score_delta"`
}

// DiffReport is the top-level before/after remediation comparison artifact.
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

// Compare computes a deterministic before/after remediation diff between two ScanReports.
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
	dr.Summary.PQCPctDelta = math.Round((dr.Summary.CurrentPQCPct-dr.Summary.BaselinePQCPct)*10) / 10
	dr.Summary.ScoreDelta = dr.Summary.CurrentScore - dr.Summary.BaselineScore

	baseMap := map[string]scanner.EndpointResult{}
	if baseline != nil {
		for _, r := range baseline.Results {
			baseMap[endpointKey(r)] = r
		}
	}
	currMap := map[string]scanner.EndpointResult{}
	if current != nil {
		for _, r := range current.Results {
			currMap[endpointKey(r)] = r
		}
	}

	seen := map[string]bool{}
	for key, after := range currMap {
		seen[key] = true
		afterCopy := after
		if before, ok := baseMap[key]; ok {
			beforeCopy := before
			ed := diffMatched(&beforeCopy, &afterCopy)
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

	sort.Slice(dr.Changes, func(i, j int) bool {
		oi, oj := changeOrder(dr.Changes[i].Change), changeOrder(dr.Changes[j].Change)
		if oi != oj {
			return oi < oj
		}
		return dr.Changes[i].Address < dr.Changes[j].Address
	})

	return dr
}

func diffMatched(before, after *scanner.EndpointResult) EndpointDiff {
	resolved, newF := diffFindings(before.Findings, after.Findings)
	bStatus, aStatus := statusRank(before.Status), statusRank(after.Status)
	bGrade, aGrade := gradeRank(before.Grade), gradeRank(after.Grade)

	pqcUpgraded := !before.PQCReady && after.PQCReady
	pqcRegressed := before.PQCReady && !after.PQCReady
	intolResolved := before.HybridClientHelloIntolerant && !after.HybridClientHelloIntolerant && after.Status != scanner.StatusUnreachable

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

	return EndpointDiff{
		Address:             endpointKey(*after),
		Host:                after.Host,
		Port:                after.Port,
		Change:              change,
		Summary:             buildSummaryLine(change, before, after, resolved, newF),
		Before:              before,
		After:               after,
		ResolvedFindings:    resolved,
		NewFindings:         newF,
		PQCUpgraded:         pqcUpgraded,
		PQCRegressed:        pqcRegressed,
		IntoleranceResolved: intolResolved,
	}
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
			verb = "Upgraded"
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
		parts = append(parts, fmt.Sprintf("resolved: %s", strings.Join(resolved, ", ")))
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
	case ChangeAdded:
		return 3
	case ChangeRemoved:
		return 4
	default:
		return 5
	}
}

func emptyVal(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}
