package explore

import (
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testLayer = "sha256:" + strings.Repeat("ab", 32)

func layerOcc(image, member string) types.Occurrence {
	return types.Occurrence{Kind: "archive", Path: "docker://" + image + "/" + testLayer + ":" + member, HostRecorded: true}
}

func TestImageKey(t *testing.T) {
	for path, want := range map[string]string{
		"alpine:latest/" + testLayer + ":etc/passwd":                           "alpine",
		"reg.example.com:5000/team/api:1.0/" + testLayer + ":a/.env":           "reg.example.com:5000/team/api",
		"reg.example.com:5000/team/api/" + testLayer + ":a/.env":               "reg.example.com:5000/team/api",
		"team/api@" + testLayer + "/" + testLayer + ":a/.env":                  "team/api",
		"team/api:1.0@" + testLayer + "/config.json":                           "team/api",
		"team/api:1.0/manifest.json":                                           "team/api",
		"team/api:1.0/manifests/" + testLayer + "/config.json":                 "team/api",
		"team/chart:1.0/blobs/" + testLayer + ":values.yaml":                   "team/chart",
		"/tmp/registry.zip/team/api:1.0/" + testLayer + ":x.zip:config.json":   "/tmp/registry.zip/team/api",
		"team/api:1.0/" + testLayer + ":blobs/" + testLayer + "/manifest.json": "team/api",
		"team/api:1.0/unknown":                                                 "",
	} {
		t.Run(path, func(t *testing.T) {
			if want != "" {
				want = "docker://" + want
			}
			assert.Equal(t, want, imageKey(types.Occurrence{Kind: "archive", Path: "docker://" + path}))
		})
	}
	assert.Empty(t, imageKey(types.Occurrence{Kind: "archive", Path: "files/a.zip:config.json"}))
	assert.Empty(t, imageKey(types.Occurrence{Kind: "git", Path: "docker://a:1/config.json"}))
}

func imageModel() (m Model, both, git *findingRow) {
	row := func(name string, occs ...types.Occurrence) *findingRow {
		f := &findingRow{FindingID: name, RuleName: name, Matches: []*matchRow{matchWith(1, occs...)}}
		f.Repositories, f.Images = facetValues(f.Matches)
		return f
	}
	both = row("A both", layerOcc("reg/api:1", "k"), layerOcc("reg/api:2", "k"), layerOcc("reg/web:1", "k"))
	webOnly := row("B web", types.Occurrence{Kind: "extended", Source: "docker", Path: "docker://reg/web:1/config.json"})
	git = row("C git", types.Occurrence{Kind: "git", Repository: "reg/api", Path: "x", HostRecorded: true})
	return newTestModel([]*findingRow{both, webOnly, git}), both, git
}

// All tags of an image are one Image value; selecting it narrows findings,
// location counts and details. A repository of the same name stays separate.
func TestModel_ImageFacet(t *testing.T) {
	m, both, git := imageModel()
	counts := func(id facetID) map[string]int {
		out := map[string]int{}
		for _, v := range m.filters.facets.Values[id] {
			out[v.Value] = v.Count
		}
		return out
	}
	assert.Equal(t, map[string]int{"reg/api": 1, "reg/web": 2}, counts(facetImage))
	assert.Equal(t, map[string]int{"reg/api": 1}, counts(facetRepository))

	selectFacetValue(t, &m, facetImage, "reg/api")
	m.applyFilters()
	assert.Equal(t, []*findingRow{both}, m.findings.rows)
	assert.Equal(t, 2, m.findings.locationCount(both))
	assert.Equal(t, 2, detailsLocations(t, m))
	assert.Equal(t, map[string]int{"reg/api": 1, "reg/web": 1}, counts(facetImage))

	m.filters.facets.resetAll()
	selectFacetValue(t, &m, facetRepository, "reg/api")
	m.applyFilters()
	assert.Equal(t, []*findingRow{git}, m.findings.rows)

	m.filters.facets.resetAll()
	m.excludePatterns = []string{"reg/web"}
	m.applyFilters()
	assert.Equal(t, []*findingRow{git}, m.findings.rows)
}

func TestFindingsPane_MultiLineSecretStaysOnOneRow(t *testing.T) {
	for _, eol := range []string{"\n", "\r\n"} {
		key := strings.Join([]string{"-----BEGIN PRIVATE KEY-----", "MIIabc", "-----END PRIVATE KEY-----"}, eol)
		fp := newFindingsPane([]*findingRow{{RuleName: "Contains Private Key", Groups: [][]byte{[]byte(key)}}, {RuleName: "Other"}})
		for _, focused := range []bool{false, true} {
			fp.focused = focused
			for width := 20; width <= 220; width++ {
				fp.setSize(width, 12)
				lines := strings.Split(fp.View(), "\n")
				require.Len(t, lines, 12, "width %d focused %v", width, focused)
				for _, l := range lines[1:] {
					require.LessOrEqual(t, ansi.StringWidth(strings.TrimRight(l, " ")), width, "width %d", width)
				}
			}
		}
		assert.Equal(t, "-----BEGIN PRIVATE KEY----- MIIabc -----END PRIVATE KEY-----", formatGroups([][]byte{[]byte(key)}))
	}
}

func TestFindingsPane_RuleNameColumnFitsLongestName(t *testing.T) {
	for _, tc := range []struct{ nameLen, want int }{{3, 11}, {25, 25}, {40, 40}, {90, 40}} {
		fp := newFindingsPane([]*findingRow{
			{RuleName: strings.Repeat("n", tc.nameLen), Groups: [][]byte{[]byte("GROUP")}},
			{RuleName: "z"},
		})
		fp.setSize(160, 12)
		view := strings.Split(stripAnsi(fp.View()), "\n")
		assert.Equal(t, tc.want+1, ansi.StringWidth(strings.TrimPrefix(view[2][:strings.Index(view[2], "Groups")], "│"))-1, "name length %d", tc.nameLen)
		assert.Contains(t, view[2], "Status")
		assert.NotContains(t, view[2], "...")
	}
}

func TestModel_LocationsExpandByClickAndKey(t *testing.T) {
	var occs []types.Occurrence
	for i := range 15 {
		occs = append(occs, layerOcc("reg/api:"+fmt.Sprint(i+10), "k"))
	}
	for _, showFilters := range []bool{true, false} {
		a := &findingRow{FindingID: "a", RuleName: "a", Matches: []*matchRow{matchWith(1, occs...)}}
		b := &findingRow{FindingID: "b", RuleName: "b", Matches: []*matchRow{matchWith(1, occs[0])}}
		m := newTestModel([]*findingRow{a, b})
		m.showFilters = showFilters
		send := func(msg tea.Msg) {
			next, _ := m.Update(msg)
			m = next.(Model)
		}
		screen := func() []string { return strings.Split(stripAnsi(m.View()), "\n") }
		shown := func() int { return strings.Count(strings.Join(screen(), "\n"), "docker://") }
		click := func(text string) {
			t.Helper()
			for y, l := range screen() {
				if strings.Contains(l, text) {
					send(tea.MouseMsg{X: 190, Y: y, Action: tea.MouseActionPress, Button: tea.MouseButtonLeft})
					return
				}
			}
			t.Fatalf("no line contains %q", text)
		}
		send(tea.WindowSizeMsg{Width: 260, Height: 70})

		require.Equal(t, 1, shown())
		click("Locations 15:") // any other line only focuses the pane
		require.Equal(t, 1, shown())
		click("▸ 14 more locations")
		require.Equal(t, 15, shown())
		send(runeKey('j')) // scrolled: the clicked row still maps to the line
		click("▾ hide 14 locations")
		require.Equal(t, 1, shown())
		send(runeKey('e'))
		require.Equal(t, 15, shown())

		send(runeKey('f'))
		send(runeKey('j')) // b has one location: nothing to expand
		require.NotContains(t, strings.Join(screen(), "\n"), "click or e")
		send(runeKey('k'))
		require.Equal(t, 1, shown(), "a different finding starts collapsed")
	}
}

// Update must size the panes it scrolls: with a stale size, G left only the
// last row on screen.
func TestModel_JumpToEndFillsFindingsPane(t *testing.T) {
	var rows []*findingRow
	for i := range 40 {
		rows = append(rows, &findingRow{FindingID: fmt.Sprint(i), RuleName: fmt.Sprintf("rule%02d", i)})
	}
	m := newTestModel(rows)
	for _, msg := range []tea.Msg{tea.WindowSizeMsg{Width: 160, Height: 50}, runeKey('G')} {
		next, _ := m.Update(msg)
		m = next.(Model)
	}
	assert.Equal(t, 40-m.findings.visibleRows(), m.findings.offset)
	assert.Greater(t, m.findings.visibleRows(), 5)
}

// Capture groups, named groups and the matched snippet show at most 4 lines
// until their own line is clicked; e expands or collapses all of them.
func TestModel_LongValuesCollapseToFourLines(t *testing.T) {
	var keyLines []string
	for i := range 20 {
		keyLines = append(keyLines, fmt.Sprintf("KEYLINE%02d", i))
	}
	key := []byte(strings.Join(keyLines, "\n") + "\n")
	mr := matchWith(1, layerOcc("reg/api:1", "k"))
	mr.NamedGroups = map[string][]byte{"beta": key, "alpha": key, "short": []byte("one")}
	mr.Snippet.Matching = []byte(strings.Join(keyLines, "\n"))
	m := newTestModel([]*findingRow{{FindingID: "a", RuleName: "a", Groups: [][]byte{key, []byte("a\nb\nc\nd")}, Matches: []*matchRow{mr}}})
	send := func(msg tea.Msg) {
		next, _ := m.Update(msg)
		m = next.(Model)
	}
	text := func() string { return stripAnsi(strings.Join(m.details.contentLines(), "\n")) }
	shown := func() int { return strings.Count(text(), "KEYLINE") }
	click := func(label string, nth int) {
		t.Helper()
		// Below the findings pane, whose rows also show the value.
		top := (m.height - 2) * 40 / 100
		for y, l := range strings.Split(stripAnsi(m.View()), "\n") {
			if y >= top && strings.Contains(l, label) {
				if nth == 0 {
					send(tea.MouseMsg{X: 100, Y: y, Action: tea.MouseActionPress, Button: tea.MouseButtonLeft})
					return
				}
				nth--
			}
		}
		t.Fatalf("no line contains %q", label)
	}
	send(tea.WindowSizeMsg{Width: 200, Height: 100})

	require.Equal(t, 4*4, shown())
	require.Equal(t, 4, strings.Count(text(), "▸ 16 more lines"), "a 4-line value has no toggle")
	require.Less(t, strings.Index(text(), "alpha:"), strings.Index(text(), "beta:"))

	for nth := range 4 { // group 1, alpha, beta, snippet: each on its own
		click("▸ 16 more lines", nth)
		require.Equal(t, 3*4+20, shown())
		click("▾ hide 16 lines", 0)
		require.Equal(t, 4*4, shown())
	}

	click("▸ 16 more lines", 1)
	send(runeKey('e')) // some are collapsed: expand the rest
	require.Equal(t, 4*20, shown())
	send(runeKey('e'))
	require.Equal(t, 4*4, shown())

	// Collapsing from the end of a value scrolls back to it.
	send(tea.WindowSizeMsg{Width: 200, Height: 30})
	click("▸ 16 more lines", 0)
	m.details.offset = 15
	click("▾ hide 16 lines", 0)
	require.Contains(t, stripAnsi(m.details.View()), "KEYLINE00")
}
