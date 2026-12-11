// Package netpolicy keeps titus offline unless the user opts in.
//
// Titus makes no network connections by default. A feature that needs the
// network (validation, dynamic scoring, remote targets, enumeration of
// online services) calls Require first and fails fast when the user has not
// opted in with the global --online flag or TITUS_ONLINE=1.
//
// As defence in depth, GuardDefaultTransport (called by the CLI at startup)
// wraps the dialer and proxy selection of http.DefaultTransport, which every
// titus HTTP client without its own transport uses, so a feature that misses
// its Require call still cannot connect. Loopback addresses stay reachable:
// they never leave the host.
package netpolicy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
)

// EnvVar is the environment variable that turns network access on.
const EnvVar = "TITUS_ONLINE"

// ErrDisabled is wrapped by every error this package returns.
var ErrDisabled = errors.New("network access is disabled")

var flagOnline atomic.Bool

// SetOnline records the --online flag. It is OR-ed with TITUS_ONLINE.
func SetOnline(online bool) { flagOnline.Store(online) }

// Online reports whether network access is allowed: --online was given, or
// TITUS_ONLINE is 1, true, yes or on (any case).
func Online() bool {
	if flagOnline.Load() {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv(EnvVar))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// DisabledError says which feature needed the network.
type DisabledError struct {
	Feature string
}

func (e *DisabledError) Error() string {
	return fmt.Sprintf("%s: pass --online or set %s=1 to use %s", ErrDisabled, EnvVar, e.Feature)
}

// Is makes errors.Is(err, ErrDisabled) true.
func (e *DisabledError) Is(target error) bool { return target == ErrDisabled }

// Require returns nil when network access is allowed, and otherwise an error
// naming feature (for example "--validate").
func Require(feature string) error {
	if Online() {
		return nil
	}
	return &DisabledError{Feature: feature}
}

// DialFunc is the signature of net.Dialer.DialContext.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// GuardDial wraps next so that it refuses every non-loopback address while
// network access is disabled. Host names other than "localhost" are refused
// without being resolved, since a DNS lookup is itself network traffic.
func GuardDial(next DialFunc) DialFunc {
	if next == nil {
		next = (&net.Dialer{}).DialContext
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !Online() && !isLoopback(addr) {
			return nil, &DisabledError{Feature: "network connections (dial " + addr + ")"}
		}
		return next(ctx, network, addr)
	}
}

// GuardTransport installs GuardDial on t's dialers and checks each request's
// target host before t picks a proxy: a proxy on loopback (HTTPS_PROXY or
// ALL_PROXY pointing at a local SOCKS or HTTP proxy) would otherwise pass the
// dial check and carry the request off the host. t may be nil.
func GuardTransport(t *http.Transport) {
	if t == nil {
		return
	}
	proxy := t.Proxy
	t.Proxy = func(req *http.Request) (*url.URL, error) {
		if !Online() && !isLoopback(req.URL.Host) {
			return nil, &DisabledError{Feature: "network connections (request to " + req.URL.Host + ")"}
		}
		if proxy == nil {
			return nil, nil
		}
		return proxy(req)
	}
	t.DialContext = GuardDial(t.DialContext)
	if t.DialTLSContext != nil {
		t.DialTLSContext = GuardDial(t.DialTLSContext)
	}
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

var guardDefault sync.Once

// GuardDefaultTransport installs the offline guard on http.DefaultTransport,
// which every titus HTTP client without a transport of its own uses. The
// titus CLI calls it at startup; it changes a process-wide default, so a
// program that embeds titus as a library decides for itself. Later calls do
// nothing.
func GuardDefaultTransport() {
	guardDefault.Do(func() {
		if t, ok := http.DefaultTransport.(*http.Transport); ok {
			GuardTransport(t)
		}
	})
}
