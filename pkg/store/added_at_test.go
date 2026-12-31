//go:build !wasm

package store

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestSQLite_FindingAddedAt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	s, err := NewSQLite(path)
	require.NoError(t, err)
	// A datastore from before the column existed.
	_, err = s.db.Exec("ALTER TABLE findings DROP COLUMN added_at")
	require.NoError(t, err)
	_, err = s.db.Exec("INSERT INTO findings (structural_id, rule_id, groups_json) VALUES ('old', 'r', '[]')")
	require.NoError(t, err)
	require.NoError(t, s.Close())

	s, err = NewSQLite(path)
	require.NoError(t, err)
	defer func() { _ = s.Close() }()
	start := time.Now().Truncate(time.Second)
	require.NoError(t, s.AddFinding(&types.Finding{ID: "new", RuleID: "r"}))
	findings, err := s.GetFindings()
	require.NoError(t, err)
	require.Len(t, findings, 2)
	require.True(t, findings[0].AddedAt.IsZero(), "the date of an old finding is unknown")
	require.False(t, findings[1].AddedAt.Before(start))
	require.False(t, findings[1].AddedAt.After(time.Now()))

	// Finding it again keeps the first date.
	_, err = s.db.Exec("UPDATE findings SET added_at = 1000 WHERE structural_id = 'new'")
	require.NoError(t, err)
	require.NoError(t, s.AddFinding(&types.Finding{ID: "new", RuleID: "r"}))
	findings, err = s.GetFindings()
	require.NoError(t, err)
	require.Equal(t, int64(1000), findings[1].AddedAt.Unix())
}
