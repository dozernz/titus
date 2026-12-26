package explore

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Bubble Tea turns mouse reporting off while a pager runs and leaves it off, so
// the model must ask for it again or clicks stop working after "o".
func TestModel_PagerExitReenablesMouse(t *testing.T) {
	_, cmd := newTestModel(nil).Update(pagerFinishedMsg{})
	require.NotNil(t, cmd)
	assert.IsType(t, tea.EnableMouseCellMotion(), cmd())
}
