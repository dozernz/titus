package enum

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	registrytypes "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestDockerRegistrySharedLayers(t *testing.T) {
	for _, legacyFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacyFirst=%t", legacyFirst), func(t *testing.T) {
			routes := map[string]dockerTestResponse{
				"/v2/":                 {body: []byte("{}")},
				"/v2/_catalog":         {body: []byte(`{"repositories":["team/a","team/b"]}`)},
				"/v2/team/a/tags/list": {body: []byte(`{"tags":["latest","stable"]}`)},
				"/v2/team/b/tags/list": {body: []byte(`{"tags":["latest"]}`)},
			}
			var nested bytes.Buffer
			writer := zip.NewWriter(&nested)
			entry, err := writer.Create("nested.txt")
			require.NoError(t, err)
			_, err = entry.Write([]byte("shared nested content"))
			require.NoError(t, err)
			require.NoError(t, writer.Close())
			shared := buildTar(t, map[string][]byte{
				"shared.txt": []byte("shared layer content"), "nested.zip": nested.Bytes(),
			})
			sharedDiffID, _, err := v1.SHA256(bytes.NewReader(shared))
			require.NoError(t, err)
			var sharedDigest v1.Hash
			for i, repo := range []string{"team/a", "team/b"} {
				legacy := (i == 0) == legacyFirst
				addDockerTestImage(t, routes, repo, "latest", "2025-01-01T00:00:00Z", legacy)
				root := "/v2/" + repo
				var size int64
				sharedDigest, size = addDockerTestLayer(t, routes, root, shared)
				manifestPath := root + "/manifests/latest"
				response := routes[manifestPath]
				if legacy {
					var manifest map[string]any
					require.NoError(t, json.Unmarshal(response.body, &manifest))
					manifest["fsLayers"] = append(manifest["fsLayers"].([]any), map[string]string{"blobSum": sharedDigest.String()})
					response.body, err = json.Marshal(manifest)
				} else {
					var manifest v1.Manifest
					require.NoError(t, json.Unmarshal(response.body, &manifest))
					manifest.Layers = append(manifest.Layers, v1.Descriptor{MediaType: registrytypes.DockerLayer, Digest: sharedDigest, Size: size})
					var config v1.ConfigFile
					require.NoError(t, json.Unmarshal(routes[root+"/blobs/"+manifest.Config.Digest.String()].body, &config))
					config.RootFS.DiffIDs = append(config.RootFS.DiffIDs, sharedDiffID)
					raw, marshalErr := json.Marshal(config)
					require.NoError(t, marshalErr)
					digest, size, hashErr := v1.SHA256(bytes.NewReader(raw))
					require.NoError(t, hashErr)
					routes[root+"/blobs/"+digest.String()] = dockerTestResponse{body: raw}
					manifest.Config.Digest, manifest.Config.Size = digest, size
					response.body, err = json.Marshal(manifest)
				}
				require.NoError(t, err)
				routes[manifestPath] = response
				if i == 0 {
					routes[root+"/manifests/stable"] = response
				}
			}
			var mu sync.Mutex
			sharedDownloads := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				response, ok := routes[r.URL.Path]
				if !ok {
					http.NotFound(w, r)
					return
				}
				if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/blobs/"+sharedDigest.String()) {
					mu.Lock()
					sharedDownloads++
					mu.Unlock()
				}
				w.Header().Set("Content-Type", string(response.mediaType))
				w.Header().Set("Content-Length", fmt.Sprint(len(response.body)))
				_, _ = w.Write(response.body)
			}))
			defer server.Close()
			plainHTTP := false
			registry, err := NewDockerRegistryEnumerator(server.Listener.Addr().String(), false, &plainHTTP, Config{
				NumReaders: 4, ExtractArchives: "zip", ExtractLimits: DefaultExtractionLimits(),
			})
			require.NoError(t, err)
			registry.ScanAllTags = true
			type hit struct {
				ID         types.BlobID
				Size       int64
				Provenance string
			}
			var hits []hit
			record := func(id types.BlobID, size int64, prov types.Provenance) error {
				mu.Lock()
				defer mu.Unlock()
				hits = append(hits, hit{id, size, fmt.Sprintf("%#v", prov)})
				return nil
			}
			visit := func(content []byte, id types.BlobID, prov types.Provenance) error {
				return record(id, int64(len(content)), prov)
			}
			// The uncached scan establishes every expected metadata and file location.
			require.NoError(t, registry.Enumerate(t.Context(), visit))
			require.Equal(t, 3, sharedDownloads)
			expected := hits
			nestedLocations := 0
			for _, h := range expected {
				if strings.Contains(h.Provenance, ":nested.zip") {
					nestedLocations++
				}
			}
			require.Equal(t, 3, nestedLocations)
			hits = nil
			sharedDownloads = 0
			repeated := 0
			require.NoError(t, registry.EnumerateWithDuplicates(t.Context(), visit, func(id types.BlobID, size int64, prov types.Provenance) error {
				mu.Lock()
				repeated++
				mu.Unlock()
				return record(id, size, prov)
			}))
			require.Equal(t, 1, sharedDownloads, "shared compressed layer must be fetched once across tags and repositories")
			require.Positive(t, repeated)
			require.ElementsMatch(t, expected, hits, "replay must preserve metadata, nested archive paths, sizes, and image locations")
			// A new enumeration has its own cache and fetches the shared layer again.
			require.NoError(t, registry.EnumerateWithDuplicates(t.Context(), visit, record))
			require.Equal(t, 2, sharedDownloads)
			// A CLI can retain only matching files in replay records. Clean
			// files are still scanned once, but never replayed for later tags.
			secretID := types.ComputeBlobID([]byte("shared layer content"))
			registry.KeepLayerBlob = func(_ context.Context, id types.BlobID) (bool, error) { return id == secretID, nil }
			var replayed []types.BlobID
			require.NoError(t, registry.EnumerateWithDuplicates(t.Context(), visit, func(id types.BlobID, _ int64, _ types.Provenance) error {
				mu.Lock()
				defer mu.Unlock()
				replayed = append(replayed, id)
				return nil
			}))
			require.Equal(t, []types.BlobID{secretID, secretID}, replayed)
		})
	}
}
