package enum

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/google/go-containerregistry/pkg/name"
	"golang.org/x/sync/errgroup"
)

// ListAllTags shares the bulk scanner's parallel tag inventory, then enriches
// tags with timestamps and compressed sizes using a bounded metadata pool.
func (e *DockerRegistryEnumerator) ListAllTags(ctx context.Context) ([]name.Repository, [][]DockerTag, error) {
	repositories, err := e.ListRepositories(ctx)
	if err != nil {
		return nil, nil, err
	}
	tags, err := e.inventoryTagsWithMetadata(ctx, repositories, true)
	if err != nil {
		return nil, nil, err
	}
	total := 0
	for _, entries := range tags {
		total += len(entries)
	}
	g, metadataCtx := errgroup.WithContext(ctx)
	g.SetLimit(dockerTagInventoryWorkers)
	var mu sync.Mutex
	completed := 0
	e.progress("Fetched metadata for %d/%d tags", 0, total)
	for i, repo := range repositories {
		for j := range tags[i] {
			if metadataCtx.Err() != nil {
				break
			}
			g.Go(func() error {
				if err := metadataCtx.Err(); err != nil {
					return err
				}
				tag := &tags[i][j]
				ref := repo.Tag(tag.Name)
				src, err := pullDockerImage(metadataCtx, e.puller, ref)
				if errors.Is(err, errDockerTagMissing) {
					e.warn("Unavailable listed tag %s: %v", ref.Name(), err)
				} else {
					if err != nil {
						return err
					}
					var raw []byte
					if src.Artifact != nil {
						raw = src.Artifact.Raw
					} else {
						raw, err = src.Image.RawManifest()
						if err != nil {
							return err
						}
					}
					if tag.Timestamp.IsZero() {
						tag.Timestamp, err = dockerTagCreated(src, raw)
						if err != nil {
							return fmt.Errorf("reading creation date for %s: %w", ref.Name(), err)
						}
					}
					size, err := dockerCompressedSize(metadataCtx, src)
					if err != nil {
						return fmt.Errorf("reading compressed size for %s: %w", ref.Name(), err)
					}
					tag.CompressedSize = &size
				}
				mu.Lock()
				completed++
				e.progress("Fetched metadata for %d/%d tags", completed, total)
				mu.Unlock()
				return nil
			})
		}
	}
	if err := g.Wait(); err != nil {
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	for _, entries := range tags {
		slices.SortStableFunc(entries, func(a, b DockerTag) int { return b.Timestamp.Compare(a.Timestamp) })
	}
	return repositories, tags, nil
}
