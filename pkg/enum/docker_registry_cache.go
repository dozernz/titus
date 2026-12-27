package enum

import (
	"context"
	"errors"
	"fmt"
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

func (c *dockerRegistryLayerCache) scanImage(ctx context.Context, image *DockerImageEnumerator, src *imageSource, callback blobCallback) (err error) {
	if err := image.scanPlatforms(ctx, src, callback, c, 0); err != nil {
		return err
	}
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
	type sharedLayer struct {
		layer v1.Layer
		entry *dockerRegistryLayer
	}
	owned := make(map[v1.Hash]*dockerRegistryLayer)
	var fresh []v1.Layer
	var shared []sharedLayer
	// Claimed entries must settle even when cancellation leaves some queued
	// readers unstarted. Other images may already be waiting for those entries.
	defer func() {
		for digest, entry := range owned {
			select {
			case <-entry.ready:
				continue
			default:
			}
			if err == nil {
				err = fmt.Errorf("layer %s was not processed", digest)
			}
			entry.err = err
			if errors.Is(err, errDockerRateLimited) {
				// Only this image is skipped. Let a later one try again.
				c.mu.Lock()
				delete(c.layers, digest)
				c.mu.Unlock()
			}
			close(entry.ready)
		}
	}()
	for _, layer := range layers {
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
			shared = append(shared, sharedLayer{layer, cached})
		} else {
			owned[digest] = cached
			fresh = append(fresh, layer)
		}
	}
	// Cache waits must not consume per-image reader slots. Process independent
	// work before waiting/replaying shared layers, without increasing the global
	// download/decoder limit or buffering entire layers.
	err = image.scanLayers(ctx, fresh, src.ParallelLayers, func(ctx context.Context, layer v1.Layer) error {
		digest, err := layer.Digest()
		if err != nil {
			return err
		}
		cached := owned[digest]
		records, err := c.readLayer(ctx, image, src, layer, digest, callback)
		if err != nil {
			// The deferred cleanup settles this entry with the error that failed
			// the image, not the cancellation it causes in sibling layers.
			return err
		}
		cached.records = records
		close(cached.ready)
		return nil
	})
	if err != nil {
		return err
	}
	base := dockerArchivePath(image.Image, "")
	for _, item := range shared {
		select {
		case <-item.entry.ready:
		case <-ctx.Done():
			return ctx.Err()
		}
		if item.entry.err != nil {
			return item.entry.err
		}
		if len(item.entry.records) == 0 {
			c.reusedLayers.Add(1)
			continue
		}
		id, err := item.layer.Digest()
		if err != nil {
			return err
		}
		if !src.Schema1 {
			id, err = item.layer.DiffID()
			if err != nil {
				return err
			}
		}
		for _, record := range item.entry.records {
			if err := ctx.Err(); err != nil {
				return err
			}
			prov := types.ArchiveProvenance{ArchivePath: base + id.String() + record.path, MemberPath: record.member}
			if err := c.repeated(record.id, record.size, prov); err != nil {
				return err
			}
		}
		c.reusedLayers.Add(1)
	}
	return nil
}

func (c *dockerRegistryLayerCache) readLayer(ctx context.Context, image *DockerImageEnumerator, src *imageSource, layer v1.Layer, digest v1.Hash, callback blobCallback) ([]registryZIPRecord, error) {
	var records []registryZIPRecord
	err := image.scanTrackedLayer(ctx, digest.String(), func() error {
		var err error
		records, err = c.readLayerContents(ctx, image, src, layer, digest, callback)
		return err
	})
	return records, err
}

func (c *dockerRegistryLayerCache) readLayerContents(ctx context.Context, image *DockerImageEnumerator, src *imageSource, layer v1.Layer, digest v1.Hash, callback blobCallback) ([]registryZIPRecord, error) {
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
	err = image.readLayerStream(ctx, layer, src.Schema1, func(content []byte, id types.BlobID, prov types.Provenance) error {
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
