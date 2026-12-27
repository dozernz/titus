package enum

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	registrytypes "github.com/google/go-containerregistry/pkg/v1/types"
)

// dockerIndex is the multi-platform index an image was selected from.
type dockerIndex struct {
	Raw    []byte
	Digest v1.Hash
	// Others lists the index entries that were not selected.
	Others []v1.Descriptor
}

func newDockerIndex(desc *remote.Descriptor, selected v1.Hash) (*dockerIndex, error) {
	var manifest v1.IndexManifest
	if err := json.Unmarshal(desc.Manifest, &manifest); err != nil {
		return nil, err
	}
	index := &dockerIndex{Raw: desc.Manifest, Digest: desc.Digest}
	seen := map[v1.Hash]bool{selected: true}
	for _, child := range manifest.Manifests {
		if !seen[child.Digest] {
			seen[child.Digest] = true
			index.Others = append(index.Others, child)
		}
	}
	return index, nil
}

// scanPlatforms scans the index src was selected from and the platforms that
// were not selected. Those contribute only their manifest and config unless
// Config.DockerAllPlatforms also asks for their layers. OCI artifacts are
// always scanned in full. The selected image itself is left to the caller.
func (e *DockerImageEnumerator) scanPlatforms(ctx context.Context, src *imageSource, callback blobCallback, cache *dockerRegistryLayerCache, depth int) error {
	if src.Index == nil {
		return nil
	}
	if depth > maxRegistryZIPIndexDepth {
		return fmt.Errorf("manifest index nesting exceeds %d", maxRegistryZIPIndexDepth)
	}
	// The selected image keeps the top-level manifest.json path, so the index
	// is located by digest like the other manifests.
	indexPath := path.Join("manifests", src.Index.Digest.String(), "manifest.json")
	if err := e.emitMetadata(ctx, src.Index.Raw, indexPath, callback); err != nil {
		return err
	}
	for _, child := range src.Index.Others {
		if !dockerPlatformManifest(child.MediaType) {
			e.warn("Skipping %s in %s: unsupported manifest type %q", child.Digest, e.Image, child.MediaType)
			continue
		}
		key := dockerPlatformKey(child.Digest, e.config.DockerAllPlatforms)
		done, err := e.LayerState.scanned(ctx, key)
		if err != nil {
			return err
		}
		if done {
			continue
		}
		childSource, err := pullDockerImage(ctx, src.Puller, src.Reference.Context().Digest(child.Digest.String()))
		if err != nil {
			if dockerNotFound(err) {
				// Partial mirrors keep the index but not every platform.
				e.warn("Skipping unavailable platform %s in %s: %v", child.Digest, e.Image, err)
				e.incomplete = true
				continue
			}
			return err
		}
		image := e.child(child.Digest)
		if err := image.scanPlatforms(ctx, childSource, callback, cache, depth+1); err != nil {
			return err
		}
		childSource.Index = nil
		switch {
		case childSource.Artifact != nil:
			err = image.scanArtifact(ctx, childSource, callback, cache, depth+1)
		case !e.config.DockerAllPlatforms:
			err = image.emitImageMetadata(ctx, childSource, callback)
			if dockerNotFound(err) {
				e.warn("Skipping unavailable config of platform %s in %s: %v", child.Digest, e.Image, err)
				image.incomplete = true
				err = nil
			}
		case cache != nil:
			err = cache.scanImage(ctx, image, childSource, callback)
		default:
			err = image.enumerateImage(ctx, childSource, callback)
		}
		if err != nil {
			return fmt.Errorf("scanning platform %s: %w", child.Digest, err)
		}
		if image.incomplete {
			e.incomplete = true
		} else if err := e.LayerState.complete(ctx, key); err != nil {
			return err
		}
	}
	return nil
}

func (e *DockerImageEnumerator) warn(format string, args ...any) {
	if e.WarnFunc != nil {
		e.WarnFunc(format, args...)
	}
}

func dockerPlatformManifest(mediaType registrytypes.MediaType) bool {
	return mediaType == "" || mediaType.IsImage() || mediaType.IsIndex() || mediaType.IsSchema1()
}

func dockerNotFound(err error) bool {
	var response *transport.Error
	return errors.As(err, &response) && response.StatusCode == http.StatusNotFound
}
