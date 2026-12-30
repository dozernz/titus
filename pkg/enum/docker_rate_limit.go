package enum

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// dockerRateLimitMax rate limits in less than dockerRateLimitWindow abandon the
// run. Rate limits spread over a longer time never do.
const dockerRateLimitMax = 10

// dockerRateLimitWindow is a variable so tests can shorten it.
var dockerRateLimitWindow = time.Minute

// dockerRateLimitDelays are the waits before each retry of a request that was
// answered with HTTP 429. Tests shorten them.
var dockerRateLimitDelays = []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, 60 * time.Second}

var (
	// errDockerRateLimited reports a request still rate-limited after its last
	// retry. Bulk scans skip the image.
	errDockerRateLimited = errors.New("registry rate limit (HTTP 429) persisted after retries")
	// errDockerRateLimitQuit reports too many rate limits in a short time.
	errDockerRateLimitQuit = fmt.Errorf("registry rate-limited this run %d times in less than a minute (HTTP 429); stopping", dockerRateLimitMax)
)

// dockerRateLimitTransport retries HTTP 429 responses. A rate limit applies to
// the client, not to one request, so every request waits while one backs off.
type dockerRateLimitTransport struct {
	next http.RoundTripper
	warn func(string, ...any)

	mu     sync.Mutex
	hits   int         // counted 429s in this run
	recent []time.Time // when the last dockerRateLimitMax counted 429s arrived
	last   time.Time   // when the last counted 429 arrived
	quit   bool
	resume time.Time // when requests may be sent again
}

func (t *dockerRateLimitTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		if err := t.wait(req.Context()); err != nil {
			return nil, err
		}
		if attempt > 0 && req.GetBody != nil {
			body, err := req.GetBody()
			if err != nil {
				return nil, err
			}
			req = req.Clone(req.Context())
			req.Body = body
		}
		sent := time.Now()
		resp, err := t.next.RoundTrip(req)
		if err != nil || resp.StatusCode != http.StatusTooManyRequests {
			return resp, err
		}
		_, _ = io.CopyN(io.Discard, resp.Body, 64<<10)
		_ = resp.Body.Close()
		if err := t.limited(attempt, sent); err != nil {
			return nil, err
		}
		if req.Body != nil && req.Body != http.NoBody && req.GetBody == nil {
			return nil, errDockerRateLimited // The body cannot be sent again.
		}
	}
}

// limited records a 429 for a request sent at the given time and schedules its
// retry. Concurrent requests rejected together count as one rate limit.
func (t *dockerRateLimitTransport) limited(attempt int, sent time.Time) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	counted := sent.After(t.last)
	if counted {
		t.hits++
		t.last = time.Now()
		t.recent = append(t.recent, t.last)
		if n := len(t.recent) - dockerRateLimitMax; n > 0 {
			t.recent = t.recent[n:]
		}
		if len(t.recent) == dockerRateLimitMax && t.last.Sub(t.recent[0]) < dockerRateLimitWindow {
			t.quit = true
		}
	}
	if t.quit {
		return errDockerRateLimitQuit
	}
	if attempt >= len(dockerRateLimitDelays) {
		return errDockerRateLimited
	}
	delay := dockerRateLimitDelays[attempt]
	if resume := time.Now().Add(delay); resume.After(t.resume) {
		t.resume = resume
	}
	if counted && t.warn != nil {
		t.warn("Registry rate limit (HTTP 429), %d so far: retrying in %s", t.hits, delay)
	}
	return nil
}

func (t *dockerRateLimitTransport) wait(ctx context.Context) error {
	for {
		t.mu.Lock()
		delay, quit := time.Until(t.resume), t.quit
		t.mu.Unlock()
		if quit {
			return errDockerRateLimitQuit
		}
		if delay <= 0 {
			return ctx.Err()
		}
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
	}
}
