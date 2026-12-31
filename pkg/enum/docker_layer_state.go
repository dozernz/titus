package enum

import (
	"context"
	"fmt"
	"sync/atomic"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// dockerLayerCounts counts the layers of a bulk scan. Each layer read by the
// scan is counted once, however many images refer to it.
type dockerLayerCounts struct {
	scanned atomic.Int64
	skipped atomic.Int64 // scanned by an earlier --incremental run
	images  atomic.Int64 // tags whose manifest an earlier run scanned in full
}

func (c *dockerLayerCounts) summary(reused int64) string {
	s := fmt.Sprintf("Scanned %d new layers, reused %d layer references from this scan", c.scanned.Load(), reused)
	if n := c.skipped.Load(); n > 0 {
		s += fmt.Sprintf(", skipped %d layers from earlier scans", n)
	}
	if n := c.images.Load(); n > 0 {
		s += fmt.Sprintf(", skipped %d unchanged images", n)
	}
	return s
}

// DockerLayerState persists compressed layer digests across scans. Skip is
// called before opening a layer; Complete is called after a successful read.
// Complete must defer the scanned marker until queued matching/storage finishes.
// Fully scanned manifests are recorded too, under the keys below.
type DockerLayerState struct {
	// Scanned looks up a manifest key without recording it. It is nil unless
	// manifests from earlier scans should be skipped.
	Scanned  func(context.Context, string) (bool, error)
	Skip     func(context.Context, string) (bool, error)
	Complete func(context.Context, string) error
	// Link records that an image has a layer that was skipped, given the
	// layer's archive path in the image, so that its files list the image too.
	Link func(ctx context.Context, archivePath string) error
}

// dockerManifestsKey records that the datastore holds manifest keys. Without
// it, checking tags for unchanged manifests would only add requests.
const dockerManifestsKey = "manifests"

// dockerManifestKey identifies a manifest or index whose content was scanned.
// The prefix separates scans of one platform's layers from scans of them all.
func dockerManifestKey(digest v1.Hash, allPlatforms bool) string {
	if allPlatforms {
		return "manifest-all:" + digest.String()
	}
	return "manifest:" + digest.String()
}

// dockerPlatformKey identifies a platform of an index. Unless all platforms are
// scanned, only its manifest and config were.
func dockerPlatformKey(digest v1.Hash, allPlatforms bool) string {
	if allPlatforms {
		return dockerManifestKey(digest, true)
	}
	return "metadata:" + digest.String()
}

func (s *DockerLayerState) scanned(ctx context.Context, key string) (bool, error) {
	if s == nil || s.Scanned == nil {
		return false, nil
	}
	return s.Scanned(ctx, key)
}

func (s *DockerLayerState) complete(ctx context.Context, key string) error {
	if s == nil || s.Complete == nil {
		return nil
	}
	return s.Complete(ctx, key)
}

// linkLayer reports a skipped layer of the image to LayerState.
func (e *DockerImageEnumerator) linkLayer(ctx context.Context, layer v1.Layer, compressedDigest bool) error {
	if e.LayerState == nil || e.LayerState.Link == nil {
		return nil
	}
	layerID := layer.DiffID
	if compressedDigest {
		layerID = layer.Digest
	}
	id, err := layerID()
	if err != nil {
		return fmt.Errorf("reading layer ID: %w", err)
	}
	return e.LayerState.Link(ctx, dockerArchivePath(e.Image, id.String()))
}

func (e *DockerImageEnumerator) scanTrackedLayer(ctx context.Context, digest string, scan func() error) error {
	if e.LayerState != nil && e.LayerState.Skip != nil {
		skip, err := e.LayerState.Skip(ctx, digest)
		if err != nil {
			return err
		}
		if skip {
			if e.layerCounts != nil {
				e.layerCounts.skipped.Add(1)
			}
			return nil
		}
	}
	if err := scan(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if e.layerCounts != nil {
		e.layerCounts.scanned.Add(1)
	}
	return e.LayerState.complete(ctx, digest)
}
