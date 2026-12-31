package explore

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestFindingsPane_AddedColumn(t *testing.T) {
	fp := newFindingsPane([]*findingRow{
		{RuleName: "old"},
		{RuleName: "new", Seq: 1, AddedAt: time.Date(2027, 1, 2, 15, 4, 5, 0, time.Local)},
	})
	fp.setSize(140, 12)
	view := stripAnsi(fp.View())
	assert.Contains(t, view, "Added v")
	assert.Contains(t, view, "2027-01-02 15:04 ")
	assert.Regexp(t, `old .* - `, view)
	assert.NotContains(t, view, "Conf")

	fp.setSize(80, 12) // only the date fits
	view = stripAnsi(fp.View())
	assert.Contains(t, view, "2027-01-02 ")
	assert.NotContains(t, view, "15:04")
}
