package enum

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/static"
	registrytypes "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

func schedulingImage(t *testing.T, layers ...v1.Layer) *imageSource {
	t.Helper()
	image, err := mutate.AppendLayers(empty.Image, layers...)
	require.NoError(t, err)
	return &imageSource{Image: image, ParallelLayers: true}
}

func TestDockerLayerSchedulingPrioritizesIndependentWork(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	config := Config{NumReaders: 2}
	var layers []v1.Layer
	for _, name := range []string{"shared-a", "shared-b", "fresh"} {
		layers = append(layers, static.NewLayer(buildTar(t, map[string][]byte{name + ".txt": []byte(name)}), registrytypes.OCIUncompressedLayer))
	}
	var replays atomic.Int64
	cache := newDockerRegistryLayerCache(config, func(types.BlobID, int64, types.Provenance) error { replays.Add(1); return nil }, nil)
	var shared []*dockerRegistryLayer
	for i := range 2 {
		digest, err := layers[i].Digest()
		require.NoError(t, err)
		entry := &dockerRegistryLayer{ready: make(chan struct{}), records: []registryZIPRecord{{id: types.ComputeBlobID([]byte("shared")), size: 6, member: "shared.txt"}}}
		cache.layers[digest] = entry
		shared = append(shared, entry)
	}
	fresh := make(chan struct{}, 1)
	done := make(chan error, 1)
	image := NewDockerImageEnumerator("scheduling-fixture", config)
	src := schedulingImage(t, layers...)
	go func() {
		done <- cache.scanImage(ctx, image, src, func(_ []byte, _ types.BlobID, prov types.Provenance) error {
			if p, ok := prov.(types.ArchiveProvenance); ok && p.MemberPath == "fresh.txt" {
				fresh <- struct{}{}
			}
			return nil
		})
	}()
	// Both leading layers are owned by other images. A per-image reader
	// pool must still reach the independent third layer before either settles.
	select {
	case <-fresh:
	case <-ctx.Done():
		t.Fatal("independent layer was blocked behind shared-layer waits")
	}
	require.Zero(t, replays.Load())
	for _, entry := range shared {
		close(entry.ready)
	}
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal("shared layer replay did not finish")
	}
	require.Equal(t, int64(2), replays.Load())
	require.Equal(t, int64(2), cache.reusedLayers.Load())
}

func TestDockerLayerSchedulingSettlesAbandonedClaims(t *testing.T) {
	config := Config{NumReaders: 1}
	cache := newDockerRegistryLayerCache(config, func(types.BlobID, int64, types.Provenance) error { return nil }, nil)
	var layers []v1.Layer
	for _, name := range []string{"first", "second", "third"} {
		layers = append(layers, static.NewLayer(buildTar(t, map[string][]byte{name + ".txt": []byte(name)}), registrytypes.OCIUncompressedLayer))
	}
	failure := asDockerScanError(errors.New("scan callback failed"))
	err := cache.scanImage(t.Context(), NewDockerImageEnumerator("scheduling-fixture", config), schedulingImage(t, layers...), func(_ []byte, _ types.BlobID, prov types.Provenance) error {
		if _, ok := prov.(types.ArchiveProvenance); ok {
			return failure
		}
		return nil
	})
	require.ErrorIs(t, err, failure)
	require.Len(t, cache.layers, 3)
	for _, entry := range cache.layers {
		select {
		case <-entry.ready:
			require.ErrorIs(t, entry.err, failure)
		default:
			t.Fatal("unstarted layer claim would strand another image")
		}
	}
}
