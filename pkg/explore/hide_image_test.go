package explore

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Hiding an image hides its locations, and the findings with no other location.
func TestModel_HideImage(t *testing.T) {
	key := func(s string) tea.KeyMsg { return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)} }
	m, both, git := imageModel()
	web := m.data.findings[1]
	m.width, m.height = 220, 40
	m.updateLayout()
	focusImage := func(name string) {
		m.setFocus(paneFilters)
		for i, item := range m.filters.items {
			if item.Kind == filterItemValue && item.FacetID == facetImage && item.Label == name {
				m.filters.cursor = i
				return
			}
		}
		t.Fatalf("image %q not found", name)
	}

	focusImage("reg/web")
	m = send(t, m, key("-"))
	assert.Equal(t, []*findingRow{both, git}, m.findings.rows)
	assert.Equal(t, 2, m.findings.locationCount(both))
	assert.Equal(t, 2, detailsLocations(t, m))
	assert.Equal(t, 2, m.filters.facets.value(facetImage, "reg/web").Count, "a hidden image keeps its count")
	assert.Equal(t, 0, m.filters.facets.value(facetRuleName, "B web").Count)
	m.flashMsg = ""
	assert.Contains(t, stripAnsi(m.View()), "- reg/web (2)")
	assert.Contains(t, stripAnsi(m.View()), "1 image(s) hidden")
	for _, f := range m.data.findings {
		assert.Equal(t, f != web, m.filters.facets.matchesFinding(f), f.FindingID)
	}

	// A selection still shows only what is selected.
	focusImage("reg/api")
	m = send(t, m, key("x"))
	assert.Equal(t, []*findingRow{both}, m.findings.rows)
	assert.Equal(t, 2, m.findings.locationCount(both))
	m = send(t, m, key("x"))

	m = send(t, m, tea.KeyMsg{Type: tea.KeyCtrlR})
	assert.Len(t, m.findings.rows, 3)
	assert.Equal(t, 3, m.findings.locationCount(both))

	// From the findings pane, i hides the image of the first shown location.
	m.setFocus(paneFindings)
	m.findings.cursor = 0
	m.details.setFinding(both)
	m = send(t, m, key("i"))
	assert.Equal(t, []*findingRow{both, web, git}, m.findings.rows)
	assert.Equal(t, 1, m.findings.locationCount(both))
	require.Same(t, both, m.findings.selectedFinding())
	m = send(t, m, key("i"))
	assert.Equal(t, []*findingRow{git}, m.findings.rows)
	m = send(t, m, key("i"))
	assert.Equal(t, "No image selected", m.flashMsg)
	assert.Equal(t, []*findingRow{git}, m.findings.rows)
}

// Hiding an image keeps a finding that is also in a plain file, or whose
// locations are not all known.
func TestLocationFilter_HiddenImageKeepsOtherLocations(t *testing.T) {
	lf := locationFilter{"docker://reg/api": false}
	finding := func(ms ...*matchRow) *findingRow { return &findingRow{Images: []string{"reg/api"}, Matches: ms} }
	image := layerOcc("reg/api:1", "k")
	unknown := matchWith(1, image)
	unknown.LocationsErr = assert.AnError

	assert.True(t, lf.inHiddenImages(finding(matchWith(1, image))))
	assert.False(t, lf.inHiddenImages(finding(matchWith(1, image, types.Occurrence{Kind: "file", Path: "a.txt"}))))
	assert.False(t, lf.inHiddenImages(finding(matchWith(1, image), unknown)))
}
