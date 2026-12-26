package enum

import (
	"context"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/praetorian-inc/titus/pkg/types"
)

type dockerRegistryLayer struct {
	ready   chan struct{}
	records []registryZIPRecord
	err     error
}

type dockerRegistryLayerCache struct {
	layers       map[v1.Hash]*dockerRegistryLayer
	artifacts    map[string]*dockerRegistryLayer
	mu           sync.Mutex
	readers      chan struct{}
	repeated     func(types.BlobID, int64, types.Provenance) error
	keep         func(context.Context, types.BlobID) (bool, error)
	reusedLayers atomic.Int64
}

func newDockerRegistryLayerCache(config Config, repeated func(types.BlobID, int64, types.Provenance) error, keep func(context.Context, types.BlobID) (bool, error)) *dockerRegistryLayerCache {
	readers := config.NumReaders
	if readers <= 0 {
		readers = runtime.NumCPU()
	}
	return &dockerRegistryLayerCache{layers: make(map[v1.Hash]*dockerRegistryLayer), artifacts: make(map[string]*dockerRegistryLayer), readers: make(chan struct{}, readers), repeated: repeated, keep: keep}
}

func (c *dockerRegistryLayerCache) scanImage(ctx context.Context, image *DockerImageEnumerator, src *imageSource, callback blobCallback) error {
	if src.Artifact != nil {
		return image.scanArtifact(ctx, src, callback, c, 0)
	}
	if err := image.emitImageMetadata(ctx, src, callback); err != nil {
		return err
	}
	layers, err := src.Image.Layers()
	if err != nil {
		return err
	}
	base := dockerArchivePath(image.Image, "")
	return image.scanLayers(ctx, layers, src.ParallelLayers, func(ctx context.Context, layer v1.Layer) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		digest, err := layer.Digest()
		if err != nil {
			return err
		}
		c.mu.Lock()
		cached, exists := c.layers[digest]
		if !exists {
			cached = &dockerRegistryLayer{ready: make(chan struct{})}
			c.layers[digest] = cached
		}
		c.mu.Unlock()
		if exists {
			select {
			case <-cached.ready:
			case <-ctx.Done():
				return ctx.Err()
			}
			if cached.err != nil {
				return cached.err
			}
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
			c.reusedLayers.Add(1)
			return nil
		}
		cached.records, cached.err = c.readLayer(ctx, image, src, layer, digest, callback)
		close(cached.ready)
		return cached.err
	})
}

func (c *dockerRegistryLayerCache) readLayer(ctx context.Context, image *DockerImageEnumerator, src *imageSource, layer v1.Layer, digest v1.Hash, callback blobCallback) ([]registryZIPRecord, error) {
	select {
	case c.readers <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-c.readers }()
	var records []registryZIPRecord
	var err error
	id := digest
	if !src.Schema1 {
		id, err = layer.DiffID()
		if err != nil {
			return nil, err
		}
	}
	layerPath := dockerArchivePath(image.Image, id.String())
	// Each unique layer has a single reader; only that reader writes its records.
	err = image.scanLayerStream(ctx, layer, src.Schema1, func(content []byte, id types.BlobID, prov types.Provenance) error {
		archive := prov.(types.ArchiveProvenance)
		records = append(records, registryZIPRecord{
			id: id, size: int64(len(content)), member: archive.MemberPath,
			path: strings.Clone(strings.TrimPrefix(archive.ArchivePath, layerPath)),
		})
		return callback(content, id, prov)
	}, src.Puller != nil)
	if err != nil {
		return nil, err
	}
	if c.keep != nil {
		filtered := make([]registryZIPRecord, 0)
		for _, record := range records {
			keep, err := c.keep(ctx, record.id)
			if err != nil {
				return nil, err
			}
			if keep {
				filtered = append(filtered, record)
			}
		}
		records = filtered
	}
	return records, nil
}
