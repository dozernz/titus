package enum

import (
	"net/http"
	"strings"
	"sync"
)

// dockerMaxIdleDownloads keeps download connections open for reuse between
// layers, even with many more layer readers than CPUs.
const dockerMaxIdleDownloads = 256

// dockerDownloadTransport sends blob downloads over HTTP/1.1, so that each has
// its own connection. Go multiplexes HTTP/2 requests to a host over one
// connection, whose single read loop and lock limit the total throughput of
// parallel layer downloads. Other requests are small and keep using HTTP/2.
type dockerDownloadTransport struct {
	next      http.RoundTripper
	downloads http.RoundTripper
}

// dockerDownloadTransports holds the HTTP/1.1 copy of each base transport, so
// that images pulled separately share connections.
var dockerDownloadTransports sync.Map // *http.Transport -> *http.Transport

func newDockerDownloadTransport(base http.RoundTripper) http.RoundTripper {
	transport, ok := base.(*http.Transport)
	if !ok {
		return base
	}
	downloads, ok := dockerDownloadTransports.Load(transport)
	if !ok {
		// The copy keeps the proxy, TLS, and offline dial guard settings.
		http1 := transport.Clone()
		http1.ForceAttemptHTTP2 = false
		http1.Protocols = new(http.Protocols)
		http1.Protocols.SetHTTP1(true)
		// A base that already made requests has HTTP/2 set up, which the copy
		// inherits. Stop offering it to servers.
		http1.TLSNextProto = nil
		if http1.TLSClientConfig != nil {
			http1.TLSClientConfig.NextProtos = []string{"http/1.1"}
		}
		http1.MaxIdleConns = dockerMaxIdleDownloads
		http1.MaxIdleConnsPerHost = dockerMaxIdleDownloads
		downloads, _ = dockerDownloadTransports.LoadOrStore(transport, http1)
	}
	return dockerDownloadTransport{next: base, downloads: downloads.(*http.Transport)}
}

func (t dockerDownloadTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Registries often redirect blobs to a storage host, whose paths vary.
	// Response is the redirect that caused a client request.
	if req.Method == http.MethodGet && (req.Response != nil || strings.Contains(req.URL.Path, "/blobs/")) {
		return t.downloads.RoundTrip(req)
	}
	return t.next.RoundTrip(req)
}
