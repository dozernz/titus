package enum

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/praetorian-inc/titus/pkg/types"
)

// dockerNetworkFailureMax is how many images in a row may fail with a network
// error before a bulk scan stops, because the registry is then unreachable.
const dockerNetworkFailureMax = 100

// dockerRateLimitSkipMax is how many images or repositories in a row may be
// skipped because of rate limits before a bulk scan stops.
const dockerRateLimitSkipMax = 5

// DockerSkippedImage is an image that a bulk scan could not read in full.
type DockerSkippedImage struct {
	Image string
	Err   error
}

// dockerScanError marks an error of the scan itself, such as a failed datastore
// write, as opposed to an image that cannot be read. It ends a bulk scan.
type dockerScanError struct{ err error }

func (e *dockerScanError) Error() string { return e.err.Error() }
func (e *dockerScanError) Unwrap() error { return e.err }

func asDockerScanError(err error) error {
	if err == nil {
		return nil
	}
	return &dockerScanError{err}
}

// dockerFatal reports whether err ends a bulk scan instead of one image.
func dockerFatal(err error) bool {
	var scan *dockerScanError
	return errors.As(err, &scan) || errors.Is(err, errDockerRateLimitQuit)
}

// dockerNetworkFailure reports a request that got no complete response.
func dockerNetworkFailure(err error) bool {
	var network net.Error
	return !errors.Is(err, errDockerRateLimited) && (dockerStreamRetryable(err) || errors.As(err, &network))
}

// dockerTransient reports whether reading the same content again may succeed.
func dockerTransient(err error) bool {
	return errors.Is(err, errDockerRateLimited) || dockerNetworkFailure(err)
}

// dockerSkips collects the images a bulk scan skipped.
type dockerSkips struct {
	mu     sync.Mutex
	images []DockerSkippedImage
	failed int // images in a row that failed with a network error

	limited   int       // skips in a row because of rate limits
	limitedAt time.Time // when the last counted one happened
}

// succeeded records that the registry answered.
func (s *dockerSkips) succeeded() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failed, s.limited = 0, 0
}

// rateLimited records a skip because of a rate limit and returns an error when
// the scan must stop. Concurrent requests run out of retries at about the same
// time, so skips closer together than one round of retries count as one.
func (s *dockerSkips) rateLimited(err error) error {
	var round time.Duration
	for _, delay := range dockerRateLimitDelays {
		round += delay
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.limited == 0 || time.Since(s.limitedAt) >= round {
		s.limited++
		s.limitedAt = time.Now()
	}
	if s.limited >= dockerRateLimitSkipMax {
		return fmt.Errorf("stopping after rate limits caused %d skips in a row: %w", s.limited, err)
	}
	return nil
}

// SkippedImages returns the images that the last scan skipped because of errors
// or rate limits. An incremental scan tries them again.
func (e *DockerRegistryEnumerator) SkippedImages() []DockerSkippedImage {
	e.skips.mu.Lock()
	defer e.skips.mu.Unlock()
	return append([]DockerSkippedImage(nil), e.skips.images...)
}

// skipImage records that image failed with err and warns about it. It returns
// an error when the whole scan must stop.
func (e *DockerRegistryEnumerator) skipImage(ctx context.Context, image string, err error) error {
	if ctx.Err() != nil || dockerFatal(err) {
		return fmt.Errorf("scanning Docker image %s: %w", image, err)
	}
	e.skips.mu.Lock()
	e.skips.images = append(e.skips.images, DockerSkippedImage{Image: image, Err: err})
	if dockerNetworkFailure(err) {
		e.skips.failed++
	}
	failed := e.skips.failed
	e.skips.mu.Unlock()
	e.warn("Skipping image %s: %v", image, err)
	if errors.Is(err, errDockerRateLimited) {
		return e.skips.rateLimited(err)
	}
	if failed >= dockerNetworkFailureMax {
		return fmt.Errorf("stopping after network errors on %d images in a row: %w", failed, err)
	}
	return nil
}

// markScanErrors wraps the hooks of a scan so that their errors end it.
func (e *DockerRegistryEnumerator) markScanErrors(callback blobCallback, repeated func(types.BlobID, int64, types.Provenance) error) (blobCallback, func(types.BlobID, int64, types.Provenance) error) {
	if state := e.LayerState; state != nil {
		marked := &DockerLayerState{}
		check := func(f func(context.Context, string) (bool, error)) func(context.Context, string) (bool, error) {
			if f == nil {
				return nil
			}
			return func(ctx context.Context, key string) (bool, error) {
				ok, err := f(ctx, key)
				return ok, asDockerScanError(err)
			}
		}
		marked.Scanned, marked.Skip = check(state.Scanned), check(state.Skip)
		if state.Complete != nil {
			marked.Complete = func(ctx context.Context, key string) error {
				return asDockerScanError(state.Complete(ctx, key))
			}
		}
		if state.Link != nil {
			marked.Link = func(ctx context.Context, path string) error {
				return asDockerScanError(state.Link(ctx, path))
			}
		}
		e.LayerState = marked
	}
	if keep := e.KeepLayerBlob; keep != nil {
		e.KeepLayerBlob = func(ctx context.Context, id types.BlobID) (bool, error) {
			ok, err := keep(ctx, id)
			return ok, asDockerScanError(err)
		}
	}
	visit := func(content []byte, id types.BlobID, prov types.Provenance) error {
		return asDockerScanError(callback(content, id, prov))
	}
	if repeated == nil {
		return visit, nil
	}
	return visit, func(id types.BlobID, size int64, prov types.Provenance) error {
		return asDockerScanError(repeated(id, size, prov))
	}
}
