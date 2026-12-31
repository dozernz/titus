package explore

import (
	"slices"
	"time"

	"github.com/praetorian-inc/titus/pkg/types"
)

// Options configure what explore loads.
type Options struct {
	// Since, when set, hides results older than it: a finding is shown only
	// when at least one of its dated (git commit) locations is on or after
	// Since, or when none of its locations has a date (plain files, extended
	// provenance). Dated locations before Since are hidden from the findings
	// that remain.
	Since time.Time

	// ExcludeRegexes hides findings whose matched text fits one of these
	// regular expressions. They start as "re:" patterns in the exclusion editor.
	ExcludeRegexes []string
}

// NewWithOptions is New with Options applied.
func NewWithOptions(datastorePath string, opts Options) (Model, error) {
	return newModel(datastorePath, opts)
}

// filterSince applies Options.Since to rows. Occurrence slices are shared
// between matches of one blob, so they are copied, never edited in place.
func filterSince(rows []*findingRow, since time.Time) []*findingRow {
	if since.IsZero() {
		return rows
	}
	old := func(o types.Occurrence) bool { return !o.CommitDate.IsZero() && o.CommitDate.Before(since) }
	out := rows[:0:0]
	for _, f := range rows {
		dated, recent := false, false
		for _, mr := range f.Matches {
			for _, o := range mr.Occurrences {
				if !o.CommitDate.IsZero() {
					dated = true
					recent = recent || !o.CommitDate.Before(since)
				}
			}
		}
		if dated && !recent {
			continue
		}
		if dated {
			kept := make([]*matchRow, 0, len(f.Matches))
			for _, mr := range f.Matches {
				if mr.LocationsErr == nil && len(mr.Occurrences) > 0 {
					occs := slices.DeleteFunc(slices.Clone(mr.Occurrences), old)
					if len(occs) == 0 {
						continue
					}
					c := *mr
					c.Occurrences = occs
					mr = &c
				}
				kept = append(kept, mr)
			}
			c := *f
			c.Matches = kept
			c.Repositories, c.Images = facetValues(kept)
			f = &c
		}
		out = append(out, f)
	}
	return out
}
