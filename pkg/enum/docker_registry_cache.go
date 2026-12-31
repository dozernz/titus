package enum

import (
	"context"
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
	// abandoned is set when the image reading the layer failed elsewhere, so
	// that an image waiting for the layer reads it instead of failing too.
	abandoned bool
	// skipped is set when an earlier scan completed the layer.
	skipped bool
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
	src, err = src.checkDiffIDs()
	if err != nil {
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
			if !dockerFatal(err) {
				// Only this image is skipped. Let another one read the layer.
				entry.abandoned = true
				c.forget(digest)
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
		cached, claimed := c.claim(digest)
		if claimed {
			owned[digest] = cached
			fresh = append(fresh, layer)
		} else {
			shared = append(shared, sharedLayer{layer, cached})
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
		return c.readClaimed(ctx, image, src, layer, digest, owned[digest], callback)
	})
	if err != nil {
		return err
	}
	base := dockerArchivePath(image.Image, "")
	for _, item := range shared {
		digest, err := item.layer.Digest()
		if err != nil {
			return err
		}
		claimed := false
		for !claimed {
			select {
			case <-item.entry.ready:
			case <-ctx.Done():
				return ctx.Err()
			}
			if !item.entry.abandoned {
				break
			}
			item.entry, claimed = c.claim(digest)
		}
		if claimed {
			owned[digest] = item.entry
			if err := c.readClaimed(ctx, image, src, item.layer, digest, item.entry, callback); err != nil {
				return err
			}
			continue
		}
		if item.entry.err != nil {
			return item.entry.err
		}
		if item.entry.skipped {
			if err := image.linkLayer(ctx, item.layer, src.digestLayers()); err != nil {
				return err
			}
		}
		if len(item.entry.records) == 0 {
			c.reusedLayers.Add(1)
			continue
		}
		id := digest
		if !src.digestLayers() {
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

// claim returns the entry of a layer, and whether the caller must read it.
func (c *dockerRegistryLayerCache) claim(digest v1.Hash) (*dockerRegistryLayer, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if entry, ok := c.layers[digest]; ok {
		return entry, false
	}
	entry := &dockerRegistryLayer{ready: make(chan struct{})}
	c.layers[digest] = entry
	return entry, true
}

// forget lets a later image read a layer again.
func (c *dockerRegistryLayerCache) forget(digest v1.Hash) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.layers, digest)
}

// readClaimed reads a claimed layer and settles its entry. When ctx is done the
// layer itself is not at fault: scanImage settles the entry as abandoned.
func (c *dockerRegistryLayerCache) readClaimed(ctx context.Context, image *DockerImageEnumerator, src *imageSource, layer v1.Layer, digest v1.Hash, entry *dockerRegistryLayer, callback blobCallback) error {
	records, skipped, err := c.readLayer(ctx, image, src, layer, digest, callback)
	if err != nil && ctx.Err() != nil {
		return err
	}
	entry.records, entry.skipped, entry.err = records, skipped, err
	if dockerTransient(err) {
		c.forget(digest)
	}
	close(entry.ready)
	return err
}

func (c *dockerRegistryLayerCache) readLayer(ctx context.Context, image *DockerImageEnumerator, src *imageSource, layer v1.Layer, digest v1.Hash, callback blobCallback) (records []registryZIPRecord, skipped bool, err error) {
	skipped = true
	err = image.scanTrackedLayer(ctx, digest.String(), func() error {
		var err error
		skipped = false
		records, err = c.readLayerContents(ctx, image, src, layer, digest, callback)
		return err
	})
	if err == nil && skipped {
		err = image.linkLayer(ctx, layer, src.digestLayers())
	}
	return records, skipped, err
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
	if !src.digestLayers() {
		id, err = layer.DiffID()
		if err != nil {
			return nil, err
		}
	}
	layerPath := dockerArchivePath(image.Image, id.String())
	// Each unique layer has a single reader; only that reader writes its records.
	err = image.readLayerStream(ctx, layer, src.digestLayers(), func(content []byte, id types.BlobID, prov types.Provenance) error {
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
