package explore

import (
	"cmp"
	"slices"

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
	Excluded bool // hides matching findings; only rules can be excluded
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

// locationSelection returns the facetKey values selected in the Repository and
// Image facets together, the selection that narrows locations.
func (fs *facetState) locationSelection() map[string]bool {
	sel := fs.selectedValues(facetRepository)
	for image := range fs.selectedValues(facetImage) {
		sel[dockerScheme+image] = true
	}
	return sel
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

// excludedRules returns the names of the hidden rules.
func (fs *facetState) excludedRules() map[string]bool {
	excluded := make(map[string]bool)
	for _, v := range fs.Values[facetRuleName] {
		if v.Excluded {
			excluded[v.Value] = true
		}
	}
	return excluded
}

// toggleExcluded hides or shows a rule and reports whether it is now hidden.
// A rule cannot be both selected and hidden.
func (fs *facetState) toggleExcluded(rule string) bool {
	for _, v := range fs.Values[facetRuleName] {
		if v.Value == rule {
			v.Excluded = !v.Excluded
			v.Selected = false
			return v.Excluded
		}
	}
	return false
}

// resetAll deselects all facet values and shows hidden rules again.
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
	return matchesSelections(f, fs.selections()) && !fs.excludedRules()[f.RuleName]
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
// hidden rule keeps the count of the findings that showing it would bring back.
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
	excluded := fs.excludedRules()
	for _, f := range findings {
		if !matchesSelections(f, sels) {
			continue
		}
		// Increment counts for this finding's facet values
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
		for _, image := range f.Images {
			images[image]++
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
	RuleID           string
	RuleName         string
	Categories       []string
	Repositories     []string // distinct non-empty facetKey values (repository, else extended source) across matches, sorted
	Images           []string // distinct Docker image names without tags across matches, sorted
	Groups           [][]byte
	ValidationStatus string  // aggregated: "valid", "invalid", "undetermined", or ""
	Confidence       float64 // mean confidence across matches
	AnnotationStatus string  // "accept", "reject", or ""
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

// visibleOccurrences returns the occurrences shown under the Repository and
// Image facet selection (see locationSelection). An empty selection shows all of them (the input slice itself). A
// non-empty selection shows only occurrences whose facetKey is selected, so it
// hides those with no facet key.
func visibleOccurrences(occs []types.Occurrence, sel map[string]bool) []types.Occurrence {
	if len(sel) == 0 {
		return occs
	}
	var vis []types.Occurrence
	for _, o := range occs {
		if k := facetKey(o); k != "" && sel[k] {
			vis = append(vis, o)
		}
	}
	return vis
}
