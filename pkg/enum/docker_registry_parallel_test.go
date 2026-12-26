package enum

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestDockerScanAllImageConcurrency(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started := make(chan struct{}, 4)
	release := make(chan struct{})
	var active, maximum atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v2/":
			_, _ = fmt.Fprint(w, "{}")
		case r.URL.Path == "/v2/_catalog":
			_, _ = fmt.Fprint(w, `{"repositories":["team/app"]}`)
		case strings.HasSuffix(r.URL.Path, "/tags/list"):
			_, _ = fmt.Fprint(w, `{"tags":["a","b","c","d"]}`)
		case strings.Contains(r.URL.Path, "/manifests/"):
			current := active.Add(1)
			defer active.Add(-1)
			for old := maximum.Load(); current > old; old = maximum.Load() {
				if maximum.CompareAndSwap(old, current) {
					break
				}
			}
			started <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v1+json")
			_, _ = fmt.Fprint(w, `{"schemaVersion":1,"fsLayers":[],"history":[{"v1Compatibility":"{}"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	defer cancel()
	plainHTTP := false
	registry, err := NewDockerRegistryEnumerator(server.Listener.Addr().String(), false, &plainHTTP, Config{})
	require.NoError(t, err)
	registry.ScanAllTags, registry.ImageWorkers = true, 2
	var progress []string
	registry.ProgressFunc = func(format string, args ...any) { progress = append(progress, fmt.Sprintf(format, args...)) }
	done := make(chan error, 1)
	go func() {
		done <- registry.Enumerate(ctx, func([]byte, types.BlobID, types.Provenance) error { return nil })
	}()
	for range 2 {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("image metadata requests did not overlap")
		}
	}
	close(release)
	select {
	case err := <-done:
		require.NoError(t, err)
		require.Equal(t, int64(2), maximum.Load())
		var counts []string
		for _, line := range progress {
			if strings.HasSuffix(line, " images processed") {
				counts = append(counts, line)
			}
		}
		require.Equal(t, []string{"0/4 images processed", "1/4 images processed", "2/4 images processed", "3/4 images processed", "4/4 images processed"}, counts)
	case <-ctx.Done():
		t.Fatal("parallel image scan did not finish")
	}
}

func TestDockerScanAllSharedLayerReaderLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	routes := map[string]dockerTestResponse{
		"/v2/":                   {body: []byte("{}")},
		"/v2/_catalog":           {body: []byte(`{"repositories":["team/app"]}`)},
		"/v2/team/app/tags/list": {body: []byte(`{"tags":["a","b","c","d"]}`)},
	}
	layerPaths := make(map[string]bool)
	for _, tag := range []string{"a", "b", "c", "d"} {
		addDockerTestImage(t, routes, "team/app", tag, "2025-01-01T00:00:00Z", false)
		var manifest struct{ Layers []struct{ Digest string } }
		require.NoError(t, json.Unmarshal(routes["/v2/team/app/manifests/"+tag].body, &manifest))
		for _, layer := range manifest.Layers {
			layerPaths["/v2/team/app/blobs/"+layer.Digest] = true
		}
	}
	started, release := make(chan struct{}, 4), make(chan struct{})
	var active, maximum atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if layerPaths[r.URL.Path] && r.Method == http.MethodGet {
			current := active.Add(1)
			defer active.Add(-1)
			for old := maximum.Load(); current > old; old = maximum.Load() {
				if maximum.CompareAndSwap(old, current) {
					break
				}
			}
			started <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Type", string(response.mediaType))
		w.Header().Set("Content-Length", fmt.Sprint(len(response.body)))
		_, _ = w.Write(response.body)
	}))
	defer server.Close()
	defer cancel()
	plainHTTP := false
	registry, err := NewDockerRegistryEnumerator(server.Listener.Addr().String(), false, &plainHTTP, Config{NumReaders: 2})
	require.NoError(t, err)
	registry.ScanAllTags, registry.ImageWorkers = true, 4
	done := make(chan error, 1)
	go func() {
		done <- registry.EnumerateWithDuplicates(ctx, func([]byte, types.BlobID, types.Provenance) error { return nil }, func(types.BlobID, int64, types.Provenance) error { return nil })
	}()
	for range 2 {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("independent layers did not read concurrently")
		}
	}
	close(release)
	select {
	case err := <-done:
		require.NoError(t, err)
		require.Equal(t, int64(2), maximum.Load(), "layer reader limit must apply across images")
	case <-ctx.Done():
		t.Fatal("layer reads did not finish")
	}
}
