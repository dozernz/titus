package enum

import (
	"context"
	"fmt"
	"sync/atomic"
)

// dockerLayerCounts counts the layers of a bulk scan. Each layer read by the
// scan is counted once, however many images refer to it.
type dockerLayerCounts struct {
	scanned atomic.Int64
	skipped atomic.Int64 // scanned by an earlier --incremental run
}

func (c *dockerLayerCounts) summary(reused int64) string {
	s := fmt.Sprintf("Scanned %d new layers, reused %d layer references from this scan", c.scanned.Load(), reused)
	if n := c.skipped.Load(); n > 0 {
		s += fmt.Sprintf(", skipped %d layers from earlier scans", n)
	}
	return s
}

// DockerLayerState persists compressed layer digests across scans. Skip is
// called before opening a layer; Complete is called after a successful read.
// Complete must defer the scanned marker until queued matching/storage finishes.
type DockerLayerState struct {
	Skip     func(context.Context, string) (bool, error)
	Complete func(context.Context, string) error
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
	if e.LayerState != nil && e.LayerState.Complete != nil {
		return e.LayerState.Complete(ctx, digest)
	}
	return nil
}
