package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDockerScanAllSharedLayerLocations(t *testing.T) {
	var layer bytes.Buffer
	compressed := gzip.NewWriter(&layer)
	archive := tar.NewWriter(compressed)
	content := []byte(locTestSecret + "\n")
	require.NoError(t, archive.WriteHeader(&tar.Header{Name: "secret.txt", Mode: 0o644, Size: int64(len(content))}))
	_, err := archive.Write(content)
	require.NoError(t, err)
	require.NoError(t, archive.Close())
	require.NoError(t, compressed.Close())
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(layer.Bytes()))
	manifest := fmt.Sprintf(`{"schemaVersion":1,"fsLayers":[{"blobSum":%q}],"history":[{"v1Compatibility":"{}"}]}`, digest)
	var downloads atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body []byte
		switch {
		case r.URL.Path == "/v2/":
			body = []byte("{}")
		case r.URL.Path == "/v2/_catalog":
			body = []byte(`{"repositories":["team/a","team/b"]}`)
		case strings.HasSuffix(r.URL.Path, "/tags/list"):
			body = []byte(`{"tags":["latest","stable"]}`)
		case strings.Contains(r.URL.Path, "/manifests/"):
			w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v1+json")
			body = []byte(manifest)
		case strings.HasSuffix(r.URL.Path, "/blobs/"+digest):
			if r.Method == http.MethodGet {
				downloads.Add(1)
			}
			body = layer.Bytes()
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		_, _ = w.Write(body)
	}))
	defer server.Close()
	oldScanAll, oldIncremental, oldWorkers := scanDockerScanAll, scanIncremental, scanWorkers
	t.Cleanup(func() {
		scanDockerScanAll, scanIncremental, scanWorkers = oldScanAll, oldIncremental, oldWorkers
	})
	scanDockerScanAll, scanWorkers = true, 4
	for _, persistent := range []bool{false, true} {
		t.Run(fmt.Sprintf("persistent=%t", persistent), func(t *testing.T) {
			output := ":memory:"
			if persistent {
				output = filepath.Join(t.TempDir(), "images.ds")
			}
			for _, incremental := range []bool{false, true} {
				scanIncremental = incremental
				downloads.Store(0)
				matches := scanJSONMatches(t, scanForTest(t, server.Listener.Addr().String(), output, "json", false))
				require.Equal(t, int64(1), downloads.Load())
				require.Len(t, matches, 1)
				require.Len(t, matches[0].Locations, 4, "all tag locations must survive shared-layer reuse and incremental rescans")
			}
		})
	}
}
