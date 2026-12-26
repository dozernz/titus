package enum

import (
	"context"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/praetorian-inc/titus/pkg/types"
)

type dockerRegistryLayer struct {
	records []registryZIPRecord
}

type dockerRegistryLayerCache struct {
	layers       map[v1.Hash]*dockerRegistryLayer
	repeated     func(types.BlobID, int64, types.Provenance) error
	reusedLayers int
}

func (c *dockerRegistryLayerCache) scanImage(ctx context.Context, image *DockerImageEnumerator, src *imageSource, callback blobCallback) error {
	if err := image.emitImageMetadata(ctx, src, callback); err != nil {
		return err
	}
	layers, err := src.Image.Layers()
	if err != nil {
		return err
	}
	base := dockerArchivePath(image.Image, "")
	pending := make(map[v1.Hash]*dockerRegistryLayer)
	var unread []v1.Layer
	for _, layer := range layers {
		if err := ctx.Err(); err != nil {
			return err
		}
		digest, err := layer.Digest()
		if err != nil {
			return err
		}
		if cached, ok := c.layers[digest]; ok {
			// Schema 1 paths use the compressed digest. Modern image DiffIDs
			// come from the config already fetched by emitImageMetadata.
			id := digest
			if !src.Schema1 {
				id, err = layer.DiffID()
				if err != nil {
					return err
				}
			}
			for _, record := range cached.records {
				if err := ctx.Err(); err != nil {
					return err
				}
				prov := types.ArchiveProvenance{ArchivePath: base + id.String() + record.path, MemberPath: record.member}
				if err := c.repeated(record.id, record.size, prov); err != nil {
					return err
				}
			}
			c.reusedLayers++
			continue
		}
		if _, ok := pending[digest]; ok {
			continue
		}
		pending[digest] = new(dockerRegistryLayer)
		unread = append(unread, layer)
	}
	err = image.scanLayers(ctx, unread, src.ParallelLayers, func(ctx context.Context, layer v1.Layer) error {
		digest, err := layer.Digest()
		if err != nil {
			return err
		}
		cached := pending[digest]
		id := digest
		if !src.Schema1 {
			id, err = layer.DiffID()
			if err != nil {
				return err
			}
		}
		layerPath := base + id.String()
		// Each unique layer has a single reader; only that reader writes its records.
		return image.scanLayer(ctx, layer, src.Schema1, func(content []byte, id types.BlobID, prov types.Provenance) error {
			archive := prov.(types.ArchiveProvenance)
			cached.records = append(cached.records, registryZIPRecord{
				id: id, size: int64(len(content)), member: archive.MemberPath,
				path: strings.Clone(strings.TrimPrefix(archive.ArchivePath, layerPath)),
			})
			return callback(content, id, prov)
		})
	})
	if err != nil {
		return err
	}
	// Publish only fully read layers, after every reader has finished.
	for key, cached := range pending {
		c.layers[key] = cached
	}
	return nil
}
