package explore

import (
	"path/filepath"
	"testing"

	"github.com/praetorian-inc/titus/pkg/store"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Explore opens with the most recently stored finding first. Storing a finding
// again, as a rescan does, does not move it.
func TestModel_NewestFirst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "datastore.db")
	s, err := store.New(store.Config{Path: path})
	require.NoError(t, err)
	for _, id := range []string{"m", "z", "a", "m"} {
		require.NoError(t, s.AddFinding(&types.Finding{ID: id, RuleID: "rule." + id}))
	}
	require.NoError(t, s.Close())

	m, err := New(path)
	require.NoError(t, err)
	defer func() { _ = m.Close() }()
	ids := func() (out []string) {
		for _, f := range m.findings.rows {
			out = append(out, f.FindingID)
		}
		return out
	}
	assert.Equal(t, []string{"a", "z", "m"}, ids())
	m.applyFilters()
	assert.Equal(t, []string{"a", "z", "m"}, ids())
	assert.Equal(t, "Newest", sortFieldNames[m.findings.sortBy])
}
