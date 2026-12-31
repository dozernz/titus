package main

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/praetorian-inc/titus/pkg/enum"
	"github.com/praetorian-inc/titus/pkg/store"
)

// Layer readers finish before their queued matching jobs necessarily commit.
// Record the submission watermark at EOF, and publish the layer marker only
// once every job through that watermark has committed. Readers never wait for
// partial worker batches, and only outstanding completions need memory.
type dockerLayerProgress struct {
	store     store.Store
	submitted atomic.Uint64
	mu        sync.Mutex
	committed uint64
	finished  map[uint64]struct{}
	retries   []uint64
	layers    []dockerLayerCompletion
}

type dockerLayerCompletion struct {
	digest string
	job    uint64
}

func newDockerLayerProgress(s store.Store) *dockerLayerProgress {
	return &dockerLayerProgress{store: s, finished: make(map[uint64]struct{})}
}

func (p *dockerLayerProgress) hooks(incremental bool) *enum.DockerLayerState {
	state := &enum.DockerLayerState{
		Skip: func(ctx context.Context, digest string) (bool, error) {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			if incremental {
				scanned, err := p.store.DockerLayerScanned(digest)
				if err != nil || scanned {
					return scanned, err
				}
			}
			return false, p.store.AddDockerLayer(digest)
		},
		Complete: func(ctx context.Context, digest string) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			p.mu.Lock()
			defer p.mu.Unlock()
			p.layers = append(p.layers, dockerLayerCompletion{digest, p.submitted.Load()})
			return p.publish()
		},
	}
	if incremental {
		state.Scanned = func(ctx context.Context, key string) (bool, error) {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			return p.store.DockerLayerScanned(key)
		}
		state.Link = func(ctx context.Context, path string) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return p.store.LinkImageLayer(path)
		}
	}
	return state
}

func (p *dockerLayerProgress) complete(jobs []uint64, retries []uint64) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.retries = append(p.retries, retries...)
	for _, job := range jobs {
		p.finished[job] = struct{}{}
	}
	for {
		if _, ok := p.finished[p.committed+1]; !ok {
			break
		}
		p.committed++
		delete(p.finished, p.committed)
	}
	return p.publish()
}

func (p *dockerLayerProgress) publish() error {
	ready := 0
	for ready < len(p.layers) && p.layers[ready].job <= p.committed {
		ready++
	}
	if ready == 0 {
		return nil
	}
	if err := p.store.ExecBatch(func(tx store.Store) error {
		for _, layer := range p.layers[:ready] {
			if err := tx.MarkDockerLayerScanned(layer.digest); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	clear(p.layers[:ready])
	p.layers = p.layers[ready:]
	return nil
}

func (p *dockerLayerProgress) completeRetries() error {
	return p.complete(p.retries, nil)
}
