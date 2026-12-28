package explore

import (
	"fmt"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func hideRuleModel() Model {
	var rows []*findingRow
	for i, rule := range []string{"A rule", "B rule", "B rule", "C rule", "C rule"} {
		rows = append(rows, &findingRow{FindingID: fmt.Sprint(i), RuleName: rule, Categories: []string{"cat"}})
	}
	m := newTestModel(rows)
	m.width, m.height = 200, 40
	m.updateLayout()
	return m
}

func send(t *testing.T, m Model, msg tea.Msg) Model {
	t.Helper()
	next, _ := m.Update(msg)
	if p, ok := next.(*Model); ok {
		return *p
	}
	return next.(Model)
}

func visibleRules(m Model) (rules []string) {
	for _, r := range m.findings.rows {
		rules = append(rules, r.RuleName)
	}
	return rules
}

func ruleFacet(t *testing.T, m Model, rule string) *facetValue {
	t.Helper()
	for _, v := range m.filters.facets.Values[facetRuleName] {
		if v.Value == rule {
			return v
		}
	}
	t.Fatalf("rule %q not found", rule)
	return nil
}

func TestModel_HideRule(t *testing.T) {
	minus := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("-")}
	m := hideRuleModel()
	m.findings.cursor = 1
	m = send(t, m, minus)
	assert.Equal(t, []string{"A rule", "C rule", "C rule"}, visibleRules(m))
	assert.Equal(t, "C rule", m.findings.selectedFinding().RuleName, "keeps the place in the table")
	assert.Equal(t, 2, ruleFacet(t, m, "B rule").Count, "a hidden rule keeps its count")
	assert.Equal(t, 3, m.filters.facets.Values[facetCategory][0].Count)
	m.flashMsg = ""
	assert.Contains(t, stripAnsi(m.View()), "- B rule (2)")
	assert.Contains(t, stripAnsi(m.View()), "1 rule(s) hidden")

	// Hiding the last rules falls back to an earlier row, then to none.
	m = send(t, m, minus)
	assert.Equal(t, []string{"A rule"}, visibleRules(m))
	m = send(t, m, minus)
	assert.Empty(t, m.findings.rows)
	m = send(t, m, minus)
	assert.Empty(t, m.findings.rows)

	// The same key in the filters pane shows a rule again.
	m.setFocus(paneFilters)
	m.filters.cursor = 2 // category, A, B
	require.Equal(t, "B rule", m.filters.currentHideable().Value)
	m = send(t, m, minus)
	assert.Equal(t, []string{"B rule", "B rule"}, visibleRules(m))

	// Toggling a hidden rule shows it without selecting it.
	m.filters.cursor = 1
	m = send(t, m, tea.KeyMsg{Type: tea.KeyEnter})
	assert.False(t, ruleFacet(t, m, "A rule").Selected)
	assert.Len(t, m.findings.rows, 3)

	m = send(t, m, tea.KeyMsg{Type: tea.KeyCtrlR})
	assert.Len(t, m.findings.rows, 5)
}

func TestModel_RightClickHidesRule(t *testing.T) {
	right := func(x, y int) tea.MouseMsg {
		return tea.MouseMsg{X: x, Y: y, Action: tea.MouseActionPress, Button: tea.MouseButtonRight}
	}
	m := send(t, hideRuleModel(), right(100, 5)) // second findings row
	assert.Equal(t, []string{"A rule", "C rule", "C rule"}, visibleRules(m))
	m = send(t, m, right(5, 4)) // B rule in the filters pane
	assert.Len(t, m.findings.rows, 5)
	m = send(t, m, right(5, 2)) // the Rule Name heading
	assert.Len(t, m.findings.rows, 5)
	m = send(t, m, right(100, 15)) // below the last finding
	assert.Len(t, m.findings.rows, 5)
}
