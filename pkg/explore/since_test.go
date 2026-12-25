package explore

import (
	"testing"
	"time"

	"github.com/praetorian-inc/titus/pkg/types"
)

func TestFilterSince(t *testing.T) {
	y := func(year int) time.Time { return time.Date(year, 6, 1, 0, 0, 0, 0, time.UTC) }
	occ := func(repo string, d time.Time) types.Occurrence {
		return types.Occurrence{Kind: "git", Repository: repo, CommitDate: d}
	}
	shared := []types.Occurrence{occ("old", y(2019)), occ("new", y(2024))}
	rows := []*findingRow{
		{FindingID: "old-only", Matches: []*matchRow{{Occurrences: []types.Occurrence{occ("a", y(2018))}}}},
		{FindingID: "mixed", Matches: []*matchRow{{Occurrences: shared}}},
		{FindingID: "undated", Matches: []*matchRow{{Occurrences: []types.Occurrence{{Kind: "file", Path: "x"}}}}},
	}
	got := filterSince(rows, time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC))
	if len(got) != 2 || got[0].FindingID != "mixed" || got[1].FindingID != "undated" {
		t.Fatalf("unexpected findings: %v", got)
	}
	if o := got[0].Matches[0].Occurrences; len(o) != 1 || o[0].Repository != "new" {
		t.Fatalf("old location not hidden: %v", o)
	}
	if len(shared) != 2 || shared[0].Repository != "old" {
		t.Fatalf("shared occurrences modified: %v", shared)
	}
	if r := got[0].Repositories; len(r) != 1 || r[0] != "new" {
		t.Fatalf("repositories not recomputed: %v", r)
	}
	if len(filterSince(rows, time.Time{})) != 3 {
		t.Fatal("zero Since must keep everything")
	}
}
