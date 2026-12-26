package main

import (
	"context"
	"fmt"
	"sync"

	"github.com/praetorian-inc/titus/pkg/types"
)

// Keep completed classifications compact: clean content needs only its ID and
// one bit, not a channel, path, or provenance for each image containing it.
type dockerBlobOutcomes struct {
	mu       sync.Mutex
	complete map[types.BlobID]bool
	pending  map[types.BlobID]*dockerBlobOutcome
}

type dockerBlobOutcome struct {
	done chan struct{}
	keep bool
	err  error
}

func newDockerBlobOutcomes() *dockerBlobOutcomes {
	return &dockerBlobOutcomes{complete: make(map[types.BlobID]bool), pending: make(map[types.BlobID]*dockerBlobOutcome)}
}

func (o *dockerBlobOutcomes) claim(id types.BlobID) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, ok := o.complete[id]; ok {
		return false
	}
	if _, ok := o.pending[id]; ok {
		return false
	}
	o.pending[id] = &dockerBlobOutcome{done: make(chan struct{})}
	return true
}

func (o *dockerBlobOutcomes) finish(id types.BlobID, keep bool, err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	entry := o.pending[id]
	entry.keep, entry.err = keep, err
	if err == nil {
		o.complete[id] = keep
		delete(o.pending, id)
	}
	close(entry.done)
}

func (o *dockerBlobOutcomes) wait(ctx context.Context, id types.BlobID) (bool, error) {
	o.mu.Lock()
	keep, ok := o.complete[id]
	entry := o.pending[id]
	o.mu.Unlock()
	if ok {
		return keep, nil
	}
	if entry == nil {
		return false, fmt.Errorf("no queued scan for Docker blob %s", id.Hex())
	}
	select {
	case <-entry.done:
		return entry.keep, entry.err
	case <-ctx.Done():
		return false, ctx.Err()
	}
}
