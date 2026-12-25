package serve

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/praetorian-inc/titus/pkg/enum"
	"github.com/praetorian-inc/titus/pkg/types"
)

// maxCachedBlobs bounds the process-wide blob cache. Clean blobs cost a map
// entry each; blobs with matches also keep their matches. Past the bound new
// blobs are matched without being cached.
const maxCachedBlobs = 1 << 20

// startPool starts the shared matching pool: s.workers goroutines that run
// every match of every request. At most 2*s.workers jobs wait in its queue,
// so enumeration (and with it, reading and extraction) is held back while
// the workers are busy. stop drains the queue and waits for the workers.
func (s *Server) startPool() (stop func()) {
	pool := make(chan func(), 2*s.workers)
	var wg sync.WaitGroup
	for range s.workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range pool {
				job()
			}
		}()
	}
	s.pool = pool
	return func() {
		close(pool)
		wg.Wait()
		s.pool = nil
	}
}

// submit queues job on the pool, waiting for room. Outside Run (no pool),
// job runs at once.
func (s *Server) submit(ctx context.Context, job func()) error {
	if s.pool == nil {
		job()
		return nil
	}
	select {
	case s.pool <- job:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// do runs job on the pool and waits for it.
func (s *Server) do(ctx context.Context, job func()) error {
	done := make(chan struct{})
	if err := s.submit(ctx, func() { defer close(done); job() }); err != nil {
		return err
	}
	<-done
	return nil
}

// cacheEntry is a blob matched (or being matched) in this process. Until
// done, later copies of the blob (from any request) wait in pending, each a
// function that delivers the matches to the request that found the copy.
type cacheEntry struct {
	matches []*types.Match
	pending []func([]*types.Match)
	done    bool
}

// cleanEntry stands for every finished blob without matches.
var cleanEntry = &cacheEntry{done: true}

// blobCache remembers the matches of every blob matched in this process, so
// content seen again (the same file in many artifacts) is not matched again.
type blobCache struct {
	mu      sync.Mutex
	entries map[types.BlobID]*cacheEntry
}

func newBlobCache() *blobCache {
	return &blobCache{entries: make(map[types.BlobID]*cacheEntry)}
}

// matchStats are the counts a request reports when it is done.
type matchStats struct {
	blobs   atomic.Int64 // blobs enumerated (files, archive members, git blobs)
	bytes   atomic.Int64 // their total size
	deduped atomic.Int64 // blobs not matched because their content was already
	matches atomic.Int64 // matches emitted, counting each location
}

// enumerateAndMatch enumerates blobs and matches each on the shared pool.
// emit is called, possibly concurrently, for every blob location that has
// matches, including blobs whose matches come from the cache. The matches
// passed to emit are shared with the cache and must not be modified.
//
// With a Recorder, every blob location is recorded (with or without matches,
// and also when its content was matched earlier), under its own provenance
// and, when provenance is not nil, that client-supplied object as extended
// provenance.
func (s *Server) enumerateAndMatch(ctx context.Context, enumerator enum.Enumerator, provenance map[string]any, emit func(types.Provenance, []*types.Match) error) (*matchStats, error) {
	stats := &matchStats{}
	if s.rec != nil {
		defer s.rec.Flush()
	}
	provs := func(prov types.Provenance) []types.Provenance {
		if provenance == nil {
			return []types.Provenance{prov}
		}
		return []types.Provenance{prov, types.ExtendedProvenance{Payload: provenance}}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	fail := func(err error) {
		errOnce.Do(func() { firstErr = err; cancel() })
	}
	record := func(prov types.Provenance, size int64, blobID types.BlobID, matches []*types.Match) {
		if s.rec != nil {
			s.rec.Record(blobID, size, provs(prov), matches)
		}
	}
	deliver := func(prov types.Provenance, matches []*types.Match) {
		if len(matches) == 0 {
			return
		}
		stats.matches.Add(int64(len(matches)))
		if err := emit(prov, matches); err != nil {
			fail(err)
		}
	}

	enumErr := enumerator.Enumerate(ctx, func(content []byte, blobID types.BlobID, prov types.Provenance) error {
		size := int64(len(content))
		stats.blobs.Add(1)
		stats.bytes.Add(size)

		c := s.cache
		c.mu.Lock()
		if e, ok := c.entries[blobID]; ok {
			stats.deduped.Add(1)
			if !e.done {
				wg.Add(1)
				e.pending = append(e.pending, func(matches []*types.Match) {
					defer wg.Done()
					record(prov, size, blobID, matches)
					deliver(prov, matches)
				})
				c.mu.Unlock()
				return nil
			}
			matches := e.matches
			c.mu.Unlock()
			record(prov, size, blobID, matches)
			deliver(prov, matches)
			return nil
		}
		var entry *cacheEntry
		if len(c.entries) < maxCachedBlobs {
			entry = &cacheEntry{}
			c.entries[blobID] = entry
		}
		c.mu.Unlock()

		wg.Add(1)
		err := s.submit(ctx, func() {
			defer wg.Done()
			matches, err := s.core.ScanBlob(content, blobID)
			if err != nil {
				matches = nil
			}
			populateSourcePositions(content, matches)
			if s.rec != nil {
				s.rec.StoreBlob(content, len(matches) > 0)
			}

			var pending []func([]*types.Match)
			if entry != nil {
				c.mu.Lock()
				pending = entry.pending
				switch {
				case err != nil:
					delete(c.entries, blobID) // a later copy is matched again
				case len(matches) == 0:
					c.entries[blobID] = cleanEntry
				default:
					entry.matches, entry.pending, entry.done = matches, nil, true
				}
				entry.done = true
				c.mu.Unlock()
			}
			if err == nil {
				record(prov, size, blobID, matches)
			}
			deliver(prov, matches)
			for _, waiter := range pending {
				waiter(matches)
			}
		})
		if err != nil {
			wg.Done()
			// Never matched (the request was cancelled): release copies
			// from other requests that wait for it, without matches.
			if entry != nil {
				c.mu.Lock()
				pending := entry.pending
				entry.pending, entry.done = nil, true
				delete(c.entries, blobID)
				c.mu.Unlock()
				for _, waiter := range pending {
					waiter(nil)
				}
			}
		}
		return err
	})
	wg.Wait()
	if firstErr != nil {
		return stats, firstErr
	}
	return stats, enumErr
}
