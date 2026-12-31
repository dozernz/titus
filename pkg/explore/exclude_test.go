package explore

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/assert"
)

func excludeRow(rule string, snippets ...string) *findingRow {
	f := &findingRow{FindingID: rule, RuleName: rule}
	for i := 0; i < len(snippets); i += 2 {
		f.Matches = append(f.Matches, &matchRow{Snippet: types.Snippet{Before: []byte(snippets[i]), Matching: []byte(snippets[i+1])}})
	}
	return f
}

func TestModel_ExcludeRegex(t *testing.T) {
	m := newTestModel([]*findingRow{
		excludeRow("in match", "nacl/", "secret.py,sha256=AAAA"),
		excludeRow("before match", `"integrity":"sha512-Z+`, "CFlTWb5"),
		excludeRow("other word before", "sha512-abc password=", "hunter2"),
		excludeRow("one real match", "", "secret.py,sha256=AAAA", "key=", "AAAA"),
		excludeRow("no matches"),
	})
	m.width, m.height = 200, 40
	key := func(k tea.KeyMsg) { m = send(t, m, k) }
	paste := func(s string) { key(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s), Paste: true}) }
	enter, esc := tea.KeyMsg{Type: tea.KeyEnter}, tea.KeyMsg{Type: tea.KeyEsc}

	key(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("/")})
	paste("re:sha(")
	key(enter)
	assert.Empty(t, m.excludePatterns)
	assert.Contains(t, stripAnsi(m.View()), "missing closing )")

	m.excludeInput = ""
	key(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("re:(?i)SHA")}) // a burst without paste markers
	paste("(256|512)[-=:]")
	key(enter)
	key(esc)
	assert.ElementsMatch(t, []string{"other word before", "one real match", "no matches"}, visibleRules(m))
	assert.Equal(t, 0, ruleFacet(t, m, "in match").Count, "counts leave excluded findings out")

	// Removing the pattern brings the findings back.
	key(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("/")})
	key(tea.KeyMsg{Type: tea.KeyTab})
	key(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("x")})
	key(esc)
	assert.Len(t, m.findings.rows, 5)
	assert.Equal(t, 1, ruleFacet(t, m, "in match").Count)
}
