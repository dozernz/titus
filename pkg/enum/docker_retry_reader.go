package enum

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"time"
)

// Resume the same immutable blob at the number of bytes already delivered.
// Reopening and discarding the prefix avoids replaying tar members/callbacks
// and retains streaming memory use without buffering the layer on disk.
type dockerRetryReader struct {
	ctx      context.Context
	open     func() (io.ReadCloser, error)
	report   func(string, ...any)
	current  io.ReadCloser
	offset   int64
	attempts int
	delay    time.Duration
}

func newDockerRetryReader(ctx context.Context, open func() (io.ReadCloser, error), report func(string, ...any)) io.ReadCloser {
	return &dockerRetryReader{ctx: ctx, open: open, report: report, delay: registryRetryBaseDelay}
}

func dockerStreamRetryable(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE) {
		return true
	}
	var network net.Error
	return errors.As(err, &network) && (network.Timeout() || network.Temporary())
}

func (r *dockerRetryReader) Read(p []byte) (int, error) {
	for {
		if err := r.ctx.Err(); err != nil {
			return 0, err
		}
		if r.current == nil {
			if r.attempts > 0 {
				if r.report != nil {
					r.report("Retrying interrupted blob stream (attempt %d/%d, resuming after %d bytes)", r.attempts+1, registryRetrySteps, r.offset)
				}
				delay := r.delay * time.Duration(1<<(r.attempts-1))
				timer := time.NewTimer(delay)
				select {
				case <-timer.C:
				case <-r.ctx.Done():
					timer.Stop()
					return 0, r.ctx.Err()
				}
			}
			r.attempts++
			current, err := r.open()
			if err == nil {
				r.current = current
				if r.offset > 0 {
					_, err = io.CopyN(io.Discard, current, r.offset)
					if errors.Is(err, io.EOF) {
						err = io.ErrUnexpectedEOF
					}
				}
			}
			if err != nil {
				_ = r.Close()
				if r.attempts < registryRetrySteps && dockerStreamRetryable(err) {
					continue
				}
				return 0, fmt.Errorf("opening/resuming blob stream (attempt %d): %w", r.attempts, err)
			}
		}
		n, err := r.current.Read(p)
		r.offset += int64(n)
		if err != nil && r.attempts < registryRetrySteps && dockerStreamRetryable(err) {
			_ = r.Close()
			if n > 0 {
				return n, nil
			}
			continue
		}
		if err != nil && dockerStreamRetryable(err) {
			err = fmt.Errorf("blob stream failed after %d attempts: %w", r.attempts, err)
		}
		return n, err
	}
}

func (r *dockerRetryReader) Close() error {
	if r.current == nil {
		return nil
	}
	err := r.current.Close()
	r.current = nil
	return err
}
