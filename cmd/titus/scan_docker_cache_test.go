package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

func dockerSharedLayerTestRegistry(t *testing.T, cleanFiles, tagCount int) (*httptest.Server, *atomic.Int64, []byte, *atomic.Int64) {
	t.Helper()
	var layer bytes.Buffer
	compressed := gzip.NewWriter(&layer)
	archive := tar.NewWriter(compressed)
	content := []byte(locTestSecret + "\n")
	require.NoError(t, archive.WriteHeader(&tar.Header{Name: "secret.txt", Mode: 0o644, Size: int64(len(content))}))
	_, err := archive.Write(content)
	require.NoError(t, err)
	var clean []byte
	for i := range cleanFiles {
		content := []byte(fmt.Sprintf("ordinary clean file content %d\n", i))
		if i == 0 {
			clean = content
		}
		require.NoError(t, archive.WriteHeader(&tar.Header{Name: fmt.Sprintf("clean-%d.txt", i), Mode: 0o644, Size: int64(len(content))}))
		_, err = archive.Write(content)
		require.NoError(t, err)
	}
	require.NoError(t, archive.Close())
	require.NoError(t, compressed.Close())
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(layer.Bytes()))
	manifest := fmt.Sprintf(`{"schemaVersion":1,"fsLayers":[{"blobSum":%q}],"history":[{"v1Compatibility":"{}"}]}`, digest)
	var downloads atomic.Int64
	var imageRequests atomic.Int64
	var tags []string
	for i := range tagCount {
		tags = append(tags, fmt.Sprintf("tag-%03d", i))
	}
	tagList, err := json.Marshal(map[string]any{"tags": tags})
	require.NoError(t, err)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body []byte
		switch {
		case r.URL.Path == "/v2/":
			body = []byte("{}")
		case r.URL.Path == "/v2/_catalog":
			body = []byte(`{"repositories":["team/a","team/b"]}`)
		case strings.HasSuffix(r.URL.Path, "/tags/list"):
			body = tagList
		case strings.Contains(r.URL.Path, "/manifests/"):
			imageRequests.Add(1)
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
	t.Cleanup(server.Close)
	return server, &downloads, clean, &imageRequests
}

func TestDockerScanAllSharedLayerLocations(t *testing.T) {
	server, downloads, clean, _ := dockerSharedLayerTestRegistry(t, 1, 2)
	oldScanAll, oldIncremental, oldWorkers := scanDockerScanAll, scanIncremental, scanWorkers
	oldClean, oldImageWorkers := scanDockerStoreCleanProvenance, scanDockerImageWorkers
	t.Cleanup(func() {
		scanDockerScanAll, scanIncremental, scanWorkers = oldScanAll, oldIncremental, oldWorkers
		scanDockerStoreCleanProvenance, scanDockerImageWorkers = oldClean, oldImageWorkers
	})
	scanDockerScanAll, scanWorkers = true, 4
	scanDockerImageWorkers = 4
	for _, allProvenance := range []bool{false, true} {
		t.Run(fmt.Sprintf("allProvenance=%t", allProvenance), func(t *testing.T) {
			scanDockerStoreCleanProvenance = allProvenance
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
						if persistent && incremental {
							require.Zero(t, downloads.Load(), "completed layer digests must skip downloads on incremental rescans")
						} else {
							require.Equal(t, int64(1), downloads.Load())
						}
						require.Len(t, matches, 1)
						require.Len(t, matches[0].Locations, 4, "all tag locations must survive shared-layer reuse and incremental rescans")
						if persistent {
							db, err := sql.Open("sqlite", filepath.Join(output, "datastore.db"))
							require.NoError(t, err)
							defer db.Close()
							var layers int
							require.NoError(t, db.QueryRow("SELECT COUNT(*) FROM docker_layers WHERE scanned = 1 AND digest LIKE 'sha256:%'").Scan(&layers))
							require.Equal(t, 1, layers)
							id := types.ComputeBlobID(clean).Hex()
							var blobs, provenance int
							require.NoError(t, db.QueryRow("SELECT COUNT(*) FROM blobs WHERE id = ?", id).Scan(&blobs))
							require.Equal(t, 1, blobs, "incremental scans must still remember clean content")
							require.NoError(t, db.QueryRow("SELECT COUNT(*) FROM image_blobs b JOIN image_files f ON f.blob = b.id JOIN image_layer_refs r ON r.layer = f.layer WHERE b.blob_id = ?", id).Scan(&provenance))
							if allProvenance {
								require.Equal(t, 4, provenance)
							} else {
								require.Zero(t, provenance)
							}
						}
					}
				})
			}
		})
	}
}

func TestDockerScanAllCompactDatastoreSize(t *testing.T) {
	server, _, _, _ := dockerSharedLayerTestRegistry(t, 64, 16)
	oldAll, oldIncremental, oldClean := scanDockerScanAll, scanIncremental, scanDockerStoreCleanProvenance
	t.Cleanup(func() {
		scanDockerScanAll, scanIncremental, scanDockerStoreCleanProvenance = oldAll, oldIncremental, oldClean
	})
	scanDockerScanAll, scanIncremental = true, false
	var sizes []int64
	var provenanceCounts []int
	for _, keepClean := range []bool{false, true} {
		scanDockerStoreCleanProvenance = keepClean
		output := filepath.Join(t.TempDir(), "images.ds")
		matches := scanJSONMatches(t, scanForTest(t, server.Listener.Addr().String(), output, "json", false))
		require.Len(t, matches, 1)
		require.Len(t, matches[0].Locations, 32)
		dbPath := filepath.Join(output, "datastore.db")
		db, err := sql.Open("sqlite", dbPath)
		require.NoError(t, err)
		var provenance, blobs int
		require.NoError(t, db.QueryRow("SELECT (SELECT COUNT(*) FROM provenance) + (SELECT COUNT(*) FROM image_files)").Scan(&provenance))
		require.NoError(t, db.QueryRow("SELECT COUNT(*) FROM blobs").Scan(&blobs))
		require.NoError(t, db.Close())
		info, err := os.Stat(dbPath)
		require.NoError(t, err)
		sizes = append(sizes, info.Size())
		provenanceCounts = append(provenanceCounts, provenance)
		t.Logf("keep clean provenance=%t: %d blobs, %d provenance rows, %d bytes", keepClean, blobs, provenance, info.Size())
	}
	// A file shared by 32 images is stored once.
	require.Equal(t, 1, provenanceCounts[0])
	require.Greater(t, provenanceCounts[1], 64)
	require.Less(t, sizes[0], sizes[1])
}

func TestDockerScanAllImageLimit(t *testing.T) {
	server, downloads, _, requests := dockerSharedLayerTestRegistry(t, 1, 2)
	oldAll, oldLimit, oldIncremental := scanDockerScanAll, scanDockerImageLimit, scanIncremental
	oldWorkers := scanDockerImageWorkers
	t.Cleanup(func() {
		scanDockerScanAll, scanDockerImageLimit, scanIncremental = oldAll, oldLimit, oldIncremental
		scanDockerImageWorkers = oldWorkers
	})
	scanDockerScanAll, scanIncremental, scanDockerImageWorkers = true, false, 8
	for _, tc := range []struct{ limit, want int }{{1, 1}, {3, 3}, {0, 4}, {20, 4}} {
		t.Run(fmt.Sprintf("limit=%d", tc.limit), func(t *testing.T) {
			scanDockerImageLimit = tc.limit
			downloads.Store(0)
			requests.Store(0)
			matches := scanJSONMatches(t, scanForTest(t, server.Listener.Addr().String(), ":memory:", "json", false))
			require.Len(t, matches, 1)
			require.Len(t, matches[0].Locations, tc.want)
			require.Equal(t, int64(tc.want), requests.Load(), "unscheduled images must not fetch manifests")
			require.Equal(t, int64(1), downloads.Load())
		})
	}
}
