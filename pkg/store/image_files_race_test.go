//go:build !wasm

package store

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
)

// Scan workers that skip layers of one new image link it at the same time,
// outside a transaction.
func TestLinkImageLayer_Concurrent(t *testing.T) {
	s, err := New(Config{Path: filepath.Join(t.TempDir(), "t.db")})
	require.NoError(t, err)
	defer func() { _ = s.Close() }()

	const layers, images = 8, 100
	layer := func(i int) string { return "/sha256:" + strings.Repeat(fmt.Sprint(i), 64) }
	ids := make([]types.BlobID, layers)
	for i := range ids {
		ids[i] = types.ComputeBlobID([]byte{byte(i)})
		require.NoError(t, s.AddBlob(ids[i], 1))
		require.NoError(t, s.AddProvenance(ids[i], types.ArchiveProvenance{ArchivePath: "docker://r/first" + layer(i), MemberPath: "f"}))
	}
	for n := range images {
		var g errgroup.Group
		for i := range layers {
			g.Go(func() error { return s.LinkImageLayer(fmt.Sprintf("docker://r/new:%d%s", n, layer(i))) })
		}
		require.NoError(t, g.Wait())
	}
	for _, id := range ids {
		provs, err := s.GetAllProvenance(id)
		require.NoError(t, err)
		require.Len(t, provs, images+1)
	}
}
