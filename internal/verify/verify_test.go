package verify

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/justmaaarco/postquantumtest/internal/diff"
	"github.com/justmaaarco/postquantumtest/internal/scanner"
)

func fixtures(t *testing.T) []Snapshot {
	t.Helper()
	var ss []Snapshot
	for _, name := range []string{"baseline", "next", "day7", "day30"} {
		r, sha, err := diff.LoadReport(filepath.Join("..", "..", "research", "fixtures", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		ss = append(ss, Snapshot{r, sha})
	}
	return ss
}

func TestDevelopmentCases(t *testing.T) {
	ss := fixtures(t)
	out, err := Compare(ss, nil)
	if err != nil {
		t.Fatal(err)
	}
	expected := [][2]string{
		{"hybrid_observed", "observed_day7_and_day30"},
		{"hybrid_observed", "reversal_observed"},
		{"unknown", "not_assessable"},
		{"unknown", "not_assessable"},
		{"stable_classical", "not_assessable"},
		{"hybrid_observed", "observed_day7_and_day30"},
		{"stable_classical", "not_assessable"},
		{"stable_hybrid", "not_assessable"},
		{"hybrid_observed", "inconclusive"},
		{"hybrid_observed", "reversal_observed"},
		{"hybrid_observed", "inconclusive"},
		{"hybrid_lost", "not_assessable"},
	}
	if len(out.Decisions) != len(expected) || len(out.Sources) != 4 {
		t.Fatal("incomplete output")
	}
	for i, want := range expected {
		d := out.Decisions[i]
		if d.Change != want[0] || d.Persistence != want[1] || d.Attribution != "unknown" ||
			(d.Review == "review_for_closure") != (i == 0 || i == 5) {
			t.Errorf("case %d: %+v", i+1, d)
		}
	}
	for _, subset := range [][]Snapshot{ss[:2], ss[:3], {ss[0], ss[1], ss[3]}} {
		out, err := Compare(subset, nil)
		if err != nil {
			t.Fatal(err)
		}
		d := out.Decisions[0]
		if d.Review != "defer" || (d.Persistence != "pending" && d.Persistence != "inconclusive") {
			t.Fatalf("missing follow-up: %+v", d)
		}
	}
}

func TestInvalidInput(t *testing.T) {
	ss := fixtures(t)
	for _, bad := range [][]Snapshot{nil, ss[:1], {ss[1], ss[0]}, {ss[0], ss[0]}, {ss[0], {}}} {
		if _, err := Compare(bad, nil); err == nil {
			t.Error("accepted invalid snapshots")
		}
	}
	dup := ss[1].Report
	dup.Results = append(dup.Results, dup.Results[0])
	if _, err := Compare(ss, nil); err == nil {
		t.Error("accepted duplicate")
	}
}

func TestNoUnsupportedConclusions(t *testing.T) {
	for _, modify := range []func(*scanner.ScanReport){
		func(r *scanner.ScanReport) { r.Vantage = "other" },
		func(r *scanner.ScanReport) { r.ToolVersion = "other" },
		func(r *scanner.ScanReport) { r.GoVersion = "other" },
		func(r *scanner.ScanReport) { r.MethodologyVersion = "other" },
		func(r *scanner.ScanReport) { r.OfferedPQCGroups = nil },
		func(r *scanner.ScanReport) { r.Results[0].Input = "different.test" },
		func(r *scanner.ScanReport) { r.Results[0].Certificate = nil },
		func(r *scanner.ScanReport) { r.Results[0].BrowserProbe = nil },
		func(r *scanner.ScanReport) { r.Results[0].LandingHost = "unrelated.test" },
		func(r *scanner.ScanReport) { r.Results[0].BrowserProbe.Error = "mixed offer failed" },
		func(r *scanner.ScanReport) { r.StartedAt = time.Time{} },
		func(r *scanner.ScanReport) { r.Results[0].PQCReady = false },
		func(r *scanner.ScanReport) { r.Results[0].KeyExchange = "X25519" },
		func(r *scanner.ScanReport) { r.Results[0].ScannedAt = time.Time{} },
		func(r *scanner.ScanReport) { r.Results = r.Results[1:] },
	} {
		ss := fixtures(t)
		modify(ss[1].Report)
		out, err := Compare(ss, nil)
		if err != nil {
			t.Fatal(err)
		}
		if d := out.Decisions[0]; d.Change != "unknown" || d.Review != "defer" || d.Observations[1].Reason == "" {
			t.Fatalf("invalid evidence: %+v", d)
		}
	}
}
func TestTimeWindows(t *testing.T) {
	start := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	hybrid := func(day int) Observation { return Observation{At: start.AddDate(0, 0, day), Result: "hybrid"} }
	for _, tc := range []struct {
		a, b int
		want string
	}{
		{7, 30, "observed_day7_and_day30"}, {10, 35, "observed_day7_and_day30"},
		{6, 30, "inconclusive"}, {11, 30, "inconclusive"}, {7, 29, "pending"}, {7, 36, "inconclusive"},
	} {
		if got := persistence(start, []Observation{hybrid(tc.a), hybrid(tc.b)}); got != tc.want {
			t.Errorf("%v got %s", tc, got)
		}
	}
}

func TestRecordIsSeparate(t *testing.T) {
	ss := fixtures(t)
	rec := Record{"case01.test:443", "provider", "SIM-01", ss[1].Report.CompletedAt}
	out, err := Compare(ss[:2], []Record{rec})
	if err != nil {
		t.Fatal(err)
	}
	if d := out.Decisions[0]; d.Attribution != "provider" || d.Review != "defer" || d.Persistence != "pending" {
		t.Fatal(d)
	}
	bad := rec
	bad.ChangedAt = ss[0].Report.CompletedAt
	for _, records := range [][]Record{{bad}, {rec, rec}, {{"unknown.test:443", "operator", "private", rec.ChangedAt}}, {{"case03.test:443", "operator", "SIM-03", rec.ChangedAt}}} {
		if _, err := Compare(ss, records); err == nil {
			t.Error("accepted unsupported attribution")
		}
	}
}
