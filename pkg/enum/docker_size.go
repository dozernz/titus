package enum

import (
	"context"
	"encoding/json"
	"fmt"
	"math"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

type dockerSizeDescriptor struct {
	Digest v1.Hash `json:"digest"`
	Size   *int64  `json:"size"`
}

type dockerSizeManifest struct {
	Config   *dockerSizeDescriptor  `json:"config"`
	Layers   []dockerSizeDescriptor `json:"layers"`
	Blobs    []dockerSizeDescriptor `json:"blobs"`
	FSLayers []struct {
		BlobSum v1.Hash `json:"blobSum"`
	} `json:"fsLayers"`
}

// Compressed size counts unique config/payload blobs in the content this
// scanner selects. Manifests are metadata and excluded. No blob GET is needed;
// old schema-1 descriptors without sizes use authenticated HEAD requests.
func dockerCompressedSize(ctx context.Context, src *imageSource) (int64, error) {
	seen := make(map[v1.Hash]int64)
	manifests := make(map[v1.Hash]bool)
	var total int64
	var visit func(*imageSource, int) error
	visit = func(src *imageSource, depth int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if depth > maxRegistryZIPIndexDepth {
			return fmt.Errorf("size inventory exceeds manifest depth limit")
		}
		var raw []byte
		if src.Artifact != nil {
			raw = src.Artifact.Raw
		} else {
			var err error
			raw, err = src.Image.RawManifest()
			if err != nil {
				return err
			}
		}
		var manifest dockerSizeManifest
		if err := json.Unmarshal(raw, &manifest); err != nil {
			return err
		}
		add := func(d dockerSizeDescriptor) error {
			if d.Digest == (v1.Hash{}) {
				return fmt.Errorf("missing blob digest in image size inventory")
			}
			var size int64
			if d.Size != nil {
				size = *d.Size
			} else {
				blob, err := src.Puller.Layer(ctx, src.Reference.Context().Digest(d.Digest.String()))
				if err != nil {
					return err
				}
				size, err = blob.Size()
				if err != nil {
					return err
				}
			}
			if size < 0 {
				return fmt.Errorf("unknown or negative compressed size for %s", d.Digest)
			}
			if old, ok := seen[d.Digest]; ok {
				if old != size {
					return fmt.Errorf("inconsistent compressed sizes for %s", d.Digest)
				}
				return nil
			}
			if size > math.MaxInt64-total {
				return fmt.Errorf("compressed image size overflows int64")
			}
			seen[d.Digest] = size
			total += size
			return nil
		}
		if manifest.Config != nil && manifest.Config.Digest != (v1.Hash{}) {
			if err := add(*manifest.Config); err != nil {
				return err
			}
		}
		for _, d := range append(manifest.Layers, manifest.Blobs...) {
			if err := add(d); err != nil {
				return err
			}
		}
		for _, d := range manifest.FSLayers {
			if err := add(dockerSizeDescriptor{Digest: d.BlobSum}); err != nil {
				return err
			}
		}
		visitChild := func(child v1.Descriptor, optional bool) error {
			if manifests[child.Digest] {
				return nil
			}
			manifests[child.Digest] = true
			ref := src.Reference.Context().Digest(child.Digest.String())
			childSource, err := pullDockerImage(ctx, src.Puller, ref)
			if err != nil {
				if optional && dockerNotFound(err) {
					return nil // The scan skips it too.
				}
				return err
			}
			childSource.AllPlatforms = src.AllPlatforms
			return visit(childSource, depth+1)
		}
		if src.Artifact != nil {
			for _, child := range src.Artifact.Manifests {
				if err := visitChild(child, false); err != nil {
					return err
				}
			}
		}
		if src.AllPlatforms && src.Index != nil {
			for _, child := range src.Index.Others {
				if !dockerPlatformManifest(child.MediaType) {
					continue
				}
				if err := visitChild(child, true); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := visit(src, 0); err != nil {
		return 0, err
	}
	return total, nil
}

// ZIP entry lengths describe the stored blob bytes (which may themselves be
// gzip/zstd layers). Inspect only manifests and ZIP directory metadata here.
func (a *dockerRegistryZIP) compressedSize(ctx context.Context, digest v1.Hash) (int64, error) {
	seen := make(map[v1.Hash]bool)
	manifests := make(map[v1.Hash]bool)
	var total int64
	var visit func(v1.Hash, int) error
	visit = func(digest v1.Hash, depth int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if depth > maxRegistryZIPIndexDepth {
			return fmt.Errorf("size inventory exceeds manifest depth limit")
		}
		if manifests[digest] {
			return nil
		}
		manifests[digest] = true
		entry := a.blobs[digest]
		if entry == nil {
			return fmt.Errorf("manifest %s missing from archive", digest)
		}
		raw, err := readRegistryZIPEntry(entry, maxRegistryZIPMetadata)
		if err != nil {
			return err
		}
		var m struct {
			dockerSizeManifest
			Manifests []v1.Descriptor `json:"manifests"`
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			return err
		}
		add := func(d dockerSizeDescriptor) error {
			if d.Digest == (v1.Hash{}) {
				return fmt.Errorf("missing blob digest in image size inventory")
			}
			if seen[d.Digest] {
				return nil
			}
			seen[d.Digest] = true
			var size int64
			if blob := a.blobs[d.Digest]; blob != nil {
				if blob.UncompressedSize64 > math.MaxInt64 {
					return fmt.Errorf("compressed blob size overflows int64")
				}
				size = int64(blob.UncompressedSize64)
			} else if d.Size != nil {
				size = *d.Size
			} else {
				return fmt.Errorf("blob %s missing from archive", d.Digest)
			}
			if size < 0 || size > math.MaxInt64-total {
				return fmt.Errorf("invalid compressed blob size for %s", d.Digest)
			}
			total += size
			return nil
		}
		if m.Config != nil && m.Config.Digest != (v1.Hash{}) {
			if err := add(*m.Config); err != nil {
				return err
			}
		}
		for _, d := range append(m.Layers, m.Blobs...) {
			if err := add(d); err != nil {
				return err
			}
		}
		for _, d := range m.FSLayers {
			if err := add(dockerSizeDescriptor{Digest: d.BlobSum}); err != nil {
				return err
			}
		}
		for _, child := range m.Manifests {
			if err := visit(child.Digest, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := visit(digest, 0); err != nil {
		return 0, err
	}
	return total, nil
}
