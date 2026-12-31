package explore

import (
	"cmp"
	"slices"
	"time"

	"github.com/praetorian-inc/titus/pkg/types"
)

// facetID identifies a facet category.
type facetID int

const (
	facetRuleName facetID = iota
	facetCategory
	facetValidation
	facetRepository
	facetImage
)

// facetDef defines a facet category.
type facetDef struct {
	ID    facetID
	Label string
}

var facetDefs = []facetDef{
	{facetRuleName, "Rule Name"},
	{facetCategory, "Category"},
	{facetValidation, "Validation"},
	{facetRepository, "Repository"},
	{facetImage, "Image"},
}

// facetValue is a single selectable value within a facet.
type facetValue struct {
	FacetID  facetID
	Value    string
	Count    int
	Selected bool
	Excluded bool // hidden by the user; only rules and images can be
}

// facetState holds the complete filter state.
type facetState struct {
	Values map[facetID][]*facetValue
}

func newFacetState() *facetState {
	return &facetState{
		Values: make(map[facetID][]*facetValue),
	}
}

// buildFacets builds facet values from findings data.
// Each finding has a rule (with name and categories) and matches (with validation results).
func buildFacets(findings []*findingRow) *facetState {
	fs := newFacetState()

	ruleNames := make(map[string]int)
	categories := make(map[string]int)
	validations := make(map[string]int)
	repositories := make(map[string]int)
	images := make(map[string]int)

	for _, f := range findings {
		ruleNames[f.RuleName]++

		for _, cat := range f.Categories {
			categories[cat]++
		}

		if f.ValidationStatus != "" {
			validations[f.ValidationStatus]++
		} else {
			validations["-"]++
		}

		for _, repo := range f.Repositories {
			repositories[repo]++
		}

		for _, image := range f.Images {
			images[image]++
		}
	}

	fs.Values[facetRuleName] = mapToFacetValues(facetRuleName, ruleNames)
	fs.Values[facetCategory] = mapToFacetValues(facetCategory, categories)
	fs.Values[facetValidation] = mapToFacetValues(facetValidation, validations)
	fs.Values[facetRepository] = mapToFacetValues(facetRepository, repositories)
	fs.Values[facetImage] = mapToFacetValues(facetImage, images)

	return fs
}

func mapToFacetValues(id facetID, counts map[string]int) []*facetValue {
	values := make([]*facetValue, 0, len(counts))
	for v, c := range counts {
		values = append(values, &facetValue{FacetID: id, Value: v, Count: c})
	}
	slices.SortFunc(values, func(a, b *facetValue) int {
		return cmp.Compare(a.Value, b.Value)
	})
	return values
}

// selectedValues returns the set of selected values for a facet.
func (fs *facetState) selectedValues(id facetID) map[string]bool {
	selected := make(map[string]bool)
	for _, v := range fs.Values[id] {
		if v.Selected {
			selected[v.Value] = true
		}
	}
	return selected
}

// locationFilter narrows locations by facetKey. It holds either the selected
// keys, all true, which shows only their locations, or the hidden keys, all
// false, which shows every other location. Empty shows every location.
type locationFilter map[string]bool

// selecting reports whether the filter holds selected keys.
func (lf locationFilter) selecting() bool {
	for _, selected := range lf {
		return selected // The values are all the same.
	}
	return false
}

// shows reports whether o is visible under the filter. A location with no facet
// key is hidden by a selection only.
func (lf locationFilter) shows(o types.Occurrence) bool {
	if len(lf) == 0 {
		return true
	}
	k := facetKey(o)
	if selected, ok := lf[k]; ok && k != "" {
		return selected
	}
	return !lf.selecting()
}

// hidesMatch reports whether no location of m is visible under the filter. A
// match whose locations failed to load or were truncated is never hidden: the
// missing locations may be visible, and its warning must be (S1).
func (lf locationFilter) hidesMatch(m *matchRow) bool {
	if len(lf) == 0 || matchLocationsUnknown(m) {
		return false
	}
	if len(m.Occurrences) == 0 {
		return lf.selecting()
	}
	return !slices.ContainsFunc(m.Occurrences, lf.shows)
}

// inHiddenImages reports whether f was found in hidden images only. A selection
// is left to matchesSelections.
func (lf locationFilter) inHiddenImages(f *findingRow) bool {
	if len(lf) == 0 || lf.selecting() || len(f.Images) == 0 {
		return false
	}
	// Checked by name first, which is cheaper than testing every location.
	for _, image := range f.Images {
		if _, hidden := lf[dockerScheme+image]; !hidden {
			return false
		}
	}
	return !slices.ContainsFunc(f.Matches, func(m *matchRow) bool { return !lf.hidesMatch(m) })
}

// locationFilter returns the filter that the Repository and Image facets put on
// locations. Hidden images matter only without a selection, because a hidden
// value is never selected.
func (fs *facetState) locationFilter() locationFilter {
	lf := locationFilter(fs.selectedValues(facetRepository))
	for image := range fs.selectedValues(facetImage) {
		lf[dockerScheme+image] = true
	}
	if len(lf) == 0 {
		for image := range fs.excludedValues(facetImage) {
			lf[dockerScheme+image] = false
		}
	}
	return lf
}

// hasActiveFilters returns true if any facet has selections.
func (fs *facetState) hasActiveFilters() bool {
	for _, values := range fs.Values {
		for _, v := range values {
			if v.Selected {
				return true
			}
		}
	}
	return false
}

// excludedValues returns the set of hidden values of a facet.
func (fs *facetState) excludedValues(id facetID) map[string]bool {
	excluded := make(map[string]bool)
	for _, v := range fs.Values[id] {
		if v.Excluded {
			excluded[v.Value] = true
		}
	}
	return excluded
}

// value returns the facet value with the given name, or nil.
func (fs *facetState) value(id facetID, name string) *facetValue {
	for _, v := range fs.Values[id] {
		if v.Value == name {
			return v
		}
	}
	return nil
}

// resetAll deselects all facet values and shows hidden ones again.
func (fs *facetState) resetAll() {
	for _, values := range fs.Values {
		for _, v := range values {
			v.Selected = false
			v.Excluded = false
		}
	}
}

// matchesFinding returns true if a finding passes all active filters.
// Within a facet: OR (union). Across facets: AND (intersection).
func (fs *facetState) matchesFinding(f *findingRow) bool {
	return matchesSelections(f, fs.selections()) && !fs.excludedValues(facetRuleName)[f.RuleName] &&
		!fs.locationFilter().inHiddenImages(f)
}

// selections returns the selected values of every facet, for testing many
// findings without rescanning the facet values for each one.
func (fs *facetState) selections() map[facetID]map[string]bool {
	sels := make(map[facetID]map[string]bool, len(facetDefs))
	for _, def := range facetDefs {
		sels[def.ID] = fs.selectedValues(def.ID)
	}
	return sels
}

// matchesSelections is matchesFinding under selections read beforehand.
func matchesSelections(f *findingRow, sels map[facetID]map[string]bool) bool {
	for _, def := range facetDefs {
		selected := sels[def.ID]
		if len(selected) == 0 {
			continue // no filter active for this facet
		}

		switch def.ID {
		case facetRuleName:
			if !selected[f.RuleName] {
				return false
			}
		case facetCategory:
			found := false
			for _, cat := range f.Categories {
				if selected[cat] {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		case facetValidation:
			status := f.ValidationStatus
			if status == "" {
				status = "-"
			}
			if !selected[status] {
				return false
			}
		case facetRepository, facetImage:
			// Repositories and Images hold exactly the facet keys of the
			// finding's occurrences, so this passes iff visibleOccurrences
			// leaves at least one location of the finding. A finding with a match whose
			// locations failed to load or were truncated is kept: the missing
			// locations may be in the selection (S1).
			values := f.Repositories
			if def.ID == facetImage {
				values = f.Images
			}
			if !locationsUnknown(f) && !slices.ContainsFunc(values, func(repo string) bool { return selected[repo] }) {
				return false
			}
		}
	}
	return true
}

// updateCounts recounts facet values based on currently visible findings. A
// hidden rule keeps the count of the findings that showing it would bring back,
// and a hidden image the count of the findings in it.
func (fs *facetState) updateCounts(findings []*findingRow) {
	// Reset counts
	for _, values := range fs.Values {
		for _, v := range values {
			v.Count = 0
		}
	}

	// Counted by name first: a registry scan can hold thousands of images.
	repositories := make(map[string]int)
	images := make(map[string]int)
	sels := fs.selections()
	excluded := fs.excludedValues(facetRuleName)
	locations := fs.locationFilter()
	for _, f := range findings {
		if !matchesSelections(f, sels) {
			continue
		}
		if !excluded[f.RuleName] {
			for _, image := range f.Images {
				images[image]++
			}
		}
		if locations.inHiddenImages(f) {
			continue
		}
		// Increment counts for this finding's other facet values
		for _, v := range fs.Values[facetRuleName] {
			if v.Value == f.RuleName {
				v.Count++
			}
		}
		if excluded[f.RuleName] {
			continue
		}
		for _, v := range fs.Values[facetCategory] {
			for _, cat := range f.Categories {
				if v.Value == cat {
					v.Count++
					break
				}
			}
		}
		valStatus := f.ValidationStatus
		if valStatus == "" {
			valStatus = "-"
		}
		for _, v := range fs.Values[facetValidation] {
			if v.Value == valStatus {
				v.Count++
			}
		}
		for _, repo := range f.Repositories {
			repositories[repo]++
		}
	}
	for _, v := range fs.Values[facetRepository] {
		v.Count = repositories[v.Value]
	}
	for _, v := range fs.Values[facetImage] {
		v.Count = images[v.Value]
	}
}

// findingRow is the denormalized view model for a finding in the TUI.
// Built from types.Finding + types.Match data.
type findingRow struct {
	FindingID        string
	Seq              int // position in the order findings were stored; higher is newer
	RuleID           string
	RuleName         string
	Categories       []string
	Repositories     []string // distinct non-empty facetKey values (repository, else extended source) across matches, sorted
	Images           []string // distinct Docker image names without tags across matches, sorted
	Groups           [][]byte
	ValidationStatus string    // aggregated: "valid", "invalid", "undetermined", or ""
	AddedAt          time.Time // when the finding was first stored; zero when not recorded
	AnnotationStatus string    // "accept", "reject", or ""
	Comment          string
	Matches          []*matchRow
}

// matchRow is the denormalized view model for a match.
type matchRow struct {
	StructuralID     string
	BlobID           types.BlobID
	RuleName         string
	Location         types.Location
	Groups           [][]byte
	NamedGroups      map[string][]byte
	Snippet          types.Snippet
	ValidationStatus string
	Confidence       float64
	Message          string
	Provenance       []types.Provenance // raw rows, kept for actions that need full provenance
	Occurrences      []types.Occurrence // every location, from store.GetOccurrences; shared by the matches of one blob, do not modify
	LocationsErr     error              // why Occurrences could not be loaded; nil when they were
	ProvenanceErr    error              // why Provenance could not be loaded; nil when it was
	AnnotationStatus string
	Comment          string
}

// locationsUnknown reports whether the location list of any match of f is
// incomplete, because it failed to load or its provenance records that it
// was truncated, so the location count of f and its repositories are only a
// lower bound.
func locationsUnknown(f *findingRow) bool {
	return slices.ContainsFunc(f.Matches, matchLocationsUnknown)
}

// matchLocationsUnknown reports whether m's location list is incomplete: it
// failed to load, or the git history index did not record every location.
func matchLocationsUnknown(m *matchRow) bool {
	return m.LocationsErr != nil || types.LocationsTruncated(m.Provenance)
}

// facetKey identifies an occurrence's Repository or Image facet value: its
// Docker image (see imageKey), its repository, or for an extended location its
// source (e.g. "confluence"). It is "" for a plain file or a sourceless
// location, which have no facet value.
func facetKey(o types.Occurrence) string {
	return cmp.Or(imageKey(o), o.Repository, o.Source)
}

// visibleOccurrences returns the occurrences shown under the filter. An empty
// filter shows all of them (the input slice itself).
func visibleOccurrences(occs []types.Occurrence, lf locationFilter) []types.Occurrence {
	if len(lf) == 0 {
		return occs
	}
	var vis []types.Occurrence
	for _, o := range occs {
		if lf.shows(o) {
			vis = append(vis, o)
		}
	}
	return vis
}
