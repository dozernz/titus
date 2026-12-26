package enum

import "context"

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
		if err != nil || skip {
			return err
		}
	}
	if err := scan(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if e.LayerState != nil && e.LayerState.Complete != nil {
		return e.LayerState.Complete(ctx, digest)
	}
	return nil
}
