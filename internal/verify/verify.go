// Package verify compares local observations. It never opens a network connection.
package verify

import (
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/justmaaarco/postquantumtest/internal/scanner"
)

const Schema = "0.1.0"
const Scope = "Evidence of negotiation for the supplied Go profile only. Records are self-reported. Human review is required."

type Snapshot struct {
	Report *scanner.ScanReport
	SHA256 string
}

// Record is a redacted pointer to separately retained evidence. It never
// determines the observation or persistence result.
type Record struct {
	Address   string    `json:"address"`
	Actor     string    `json:"actor"`
	Reference string    `json:"reference"`
	ChangedAt time.Time `json:"changed_at"`
}

type Observation struct {
	At     time.Time `json:"at"`
	Result string    `json:"result"`
	Reason string    `json:"reason,omitempty"`
}

type Decision struct {
	Address      string        `json:"address"`
	Change       string        `json:"observed_change"`
	Persistence  string        `json:"persistence"`
	Attribution  string        `json:"reported_actor"`
	Reference    string        `json:"record_reference,omitempty"`
	Review       string        `json:"review"`
	Observations []Observation `json:"observations"`
}

type Result struct {
	Schema        string     `json:"schema_version"`
	Scope         string     `json:"scope"`
	Sources       []string   `json:"ordered_input_sha256"`
	RecordsDigest string     `json:"records_sha256,omitempty"`
	Decisions     []Decision `json:"decisions"`
}

func profile(a, b *scanner.ScanReport) bool {
	return a.SchemaVersion == scanner.SchemaVersion && b.SchemaVersion == a.SchemaVersion &&
		a.MethodologyVersion == scanner.MethodologyVersion && b.MethodologyVersion == a.MethodologyVersion &&
		strings.TrimSpace(a.Vantage) != "" && a.Vantage == b.Vantage &&
		a.ToolName != "" && a.ToolName == b.ToolName && a.ToolVersion != "" && a.ToolVersion == b.ToolVersion &&
		a.GoVersion != "" && a.GoVersion == b.GoVersion &&
		len(a.OfferedPQCGroups) > 0 && slices.Equal(a.OfferedPQCGroups, b.OfferedPQCGroups)
}

// Require direct, authenticated mixed-offer evidence. A fallback connection
// provides no observation of the original offer's negotiated key exchange.
func classify(r scanner.EndpointResult) (string, string) {
	if r.Status == scanner.StatusUnreachable || r.Error != "" {
		return "unknown", "unavailable"
	}
	if r.BrowserProbe == nil || !r.BrowserProbe.Succeeded || r.BrowserProbe.Error != "" || r.BrowserProbe.FailureKind != "" || r.HybridClientHelloIntolerant {
		return "unknown", "missing_or_failed_mixed_offer"
	}
	if r.Certificate == nil || !r.Certificate.ChainValid || r.Certificate.IsExpired {
		return "unknown", "certificate_unverified"
	}
	switch r.KeyExchange {
	case "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024":
		if r.PQCReady && r.Status == scanner.StatusPQCReady && r.TLSVersion == "TLS 1.3" {
			return "hybrid", ""
		}
	case "X25519", "P-256", "P-384", "P-521", "CurveP256", "CurveP384", "CurveP521", "RSA/Static":
		if !(r.KeyExchange == "RSA/Static" && r.TLSVersion == "TLS 1.3") && !r.PQCReady && ((r.TLSVersion == "TLS 1.3" && (r.Status == scanner.StatusClassicalOnly || r.Status == scanner.StatusPQCForced)) ||
			(r.TLSVersion == "TLS 1.2" && r.Status == scanner.StatusLegacyTLS)) {
			return "classical", ""
		}
	}
	return "unknown", "incomplete_or_inconsistent_fields"
}

func Compare(inputs []Snapshot, records []Record) (*Result, error) {
	if len(inputs) < 2 {
		return nil, fmt.Errorf("need baseline and next reports")
	}
	out := &Result{Schema: Schema, Scope: Scope}
	indexes := make([]map[string]scanner.EndpointResult, len(inputs))
	keys := map[string]bool{}
	for i, input := range inputs {
		report := input.Report
		if report == nil || report.CompletedAt.IsZero() || len(report.Results) == 0 {
			return nil, fmt.Errorf("report %d needs a completion time and nonempty results", i+1)
		}
		if i > 0 && !report.CompletedAt.After(inputs[i-1].Report.CompletedAt) {
			return nil, fmt.Errorf("report %d is not in strictly increasing time order", i+1)
		}
		out.Sources = append(out.Sources, input.SHA256)
		indexes[i] = make(map[string]scanner.EndpointResult)
		for _, row := range report.Results {
			address := strings.ToLower(row.Address)
			if row.Host == "" || row.Port == "" || strings.ContainsAny(address, "\r\n\t\x1b") ||
				address != strings.ToLower(net.JoinHostPort(row.Host, row.Port)) {
				return nil, fmt.Errorf("report %d needs a consistent host, port and address", i+1)
			}
			if _, seen := indexes[i][address]; seen {
				return nil, fmt.Errorf("report %d has duplicate addresses", i+1)
			}
			indexes[i][address] = row
			keys[address] = true
		}
	}
	byAddress := map[string]Record{}
	for _, r := range records {
		k := strings.ToLower(r.Address)
		if !keys[k] || (r.Actor != "operator" && r.Actor != "provider") ||
			strings.TrimSpace(r.Reference) == "" || r.ChangedAt.IsZero() {
			return nil, fmt.Errorf("invalid record or unrecognized address")
		}
		if _, ok := byAddress[k]; ok {
			return nil, fmt.Errorf("multiple records for one address require manual review")
		}
		byAddress[k] = r
	}
	for k := range keys {
		d := Decision{Address: k, Change: "unknown", Persistence: "not_assessable", Attribution: "unknown", Review: "defer"}
		base, first := indexes[0][k]
		var last time.Time
		for i, input := range inputs {
			r, ok := indexes[i][k]
			o := Observation{At: input.Report.CompletedAt, Result: "unknown"}
			switch {
			case !ok:
				o.Reason = "absent"
			case !first || strings.TrimSpace(base.Input) == "" || !strings.EqualFold(base.Input, r.Input) || (r.LandingHost != "" && !strings.EqualFold(r.Host, r.LandingHost)):
				o.Reason = "service_identity_unconfirmed"
			case !profile(inputs[0].Report, input.Report):
				o.Reason = "profile_missing_or_changed"
			case input.Report.StartedAt.IsZero() || r.ScannedAt.IsZero() || r.ScannedAt.After(input.Report.CompletedAt) ||
				r.ScannedAt.Before(input.Report.StartedAt) || !r.ScannedAt.After(last):
				o.Reason = "invalid_observation_time"
			default:
				o.At = r.ScannedAt
				o.Result, o.Reason = classify(r)
				if o.Result == "hybrid" && !slices.Contains(input.Report.OfferedPQCGroups, r.KeyExchange) {
					o.Result, o.Reason = "unknown", "unlisted_hybrid_group"
				}
			}
			last = o.At
			d.Observations = append(d.Observations, o)
		}
		a, b := d.Observations[0], d.Observations[1]
		switch {
		case a.Result == "unknown" || b.Result == "unknown":
		case a.Result == b.Result:
			d.Change = "stable_" + a.Result
		case b.Result == "classical":
			d.Change = "hybrid_lost"
		default:
			d.Change = "hybrid_observed"
			d.Persistence = persistence(b.At, d.Observations[2:])
			if d.Persistence == "observed_day7_and_day30" {
				d.Review = "review_for_closure"
			}
		}
		if record, ok := byAddress[k]; ok {
			if d.Change != "hybrid_observed" || !record.ChangedAt.After(a.At) || record.ChangedAt.After(b.At) {
				return nil, fmt.Errorf("record must fall inside an observed classical-to-hybrid interval")
			}
			d.Attribution = record.Actor
			d.Reference = record.Reference
		}
		out.Decisions = append(out.Decisions, d)
	}
	sort.Slice(out.Decisions, func(i, j int) bool { return out.Decisions[i].Address < out.Decisions[j].Address })
	return out, nil
}

func persistence(origin time.Time, obs []Observation) string {
	const day = 24 * time.Hour
	var seven, thirty, gap bool
	var elapsed time.Duration
	for _, o := range obs {
		elapsed = o.At.Sub(origin)
		if o.Result == "classical" {
			return "reversal_observed"
		}
		if o.Result == "unknown" {
			gap = true
			continue
		}
		if elapsed >= 7*day && elapsed < 11*day {
			seven = true
		}
		if elapsed >= 30*day && elapsed < 36*day {
			thirty = true
		}
	}
	switch {
	case gap || (!seven && elapsed >= 11*day) || (!thirty && elapsed >= 36*day):
		return "inconclusive"
	case seven && thirty:
		return "observed_day7_and_day30"
	default:
		return "pending"
	}
}
