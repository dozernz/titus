package enum

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	registrytypes "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestDockerCompressedSizeMetadataOnly(t *testing.T) {
	for _, schema1 := range []bool{false, true} {
		t.Run(fmt.Sprintf("schema1=%t", schema1), func(t *testing.T) {
			routes := map[string]dockerTestResponse{"/v2/": {body: []byte("{}")}}
			addDockerTestImage(t, routes, "team/app", "stable", "2025-01-01T00:00:00Z", schema1)
			var want int64
			for route, response := range routes {
				if strings.Contains(route, "/blobs/") {
					want += int64(len(response.body))
				}
			}
			// Repeated layer descriptors must not inflate the download estimate.
			manifest := routes["/v2/team/app/manifests/stable"]
			var m map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(manifest.body, &m))
			key := "layers"
			if schema1 {
				key = "fsLayers"
			}
			var layers []json.RawMessage
			require.NoError(t, json.Unmarshal(m[key], &layers))
			layers = append(layers, layers[0])
			var err error
			m[key], err = json.Marshal(layers)
			require.NoError(t, err)
			manifest.body, err = json.Marshal(m)
			require.NoError(t, err)
			routes["/v2/team/app/manifests/stable"] = manifest

			var gets, heads atomic.Int64
			server := dockerSizeTestServer(routes, &gets, &heads)
			defer server.Close()
			plainHTTP := false
			registry, err := NewDockerRegistryEnumerator(server.Listener.Addr().String(), false, &plainHTTP, Config{})
			require.NoError(t, err)
			src, err := pullDockerImage(t.Context(), registry.puller, registry.registry.Repo("team/app").Tag("stable"))
			require.NoError(t, err)
			got, err := dockerCompressedSize(t.Context(), src)
			require.NoError(t, err)
			require.Equal(t, want, got)
			require.Zero(t, gets.Load(), "size checks must never download config or layer bodies")
			if schema1 {
				require.Positive(t, heads.Load(), "legacy manifests need blob HEAD requests")
			} else {
				require.Zero(t, heads.Load(), "modern manifest descriptors already include sizes")
			}
		})
	}
}

func TestDockerCompressedSizeIndexes(t *testing.T) {
	for _, artifact := range []bool{false, true} {
		t.Run(fmt.Sprintf("artifact=%t", artifact), func(t *testing.T) {
			routes := map[string]dockerTestResponse{"/v2/": {body: []byte("{}")}}
			var want int64
			var children []v1.Descriptor
			for i, arch := range []string{"amd64", "arm64"} {
				addDockerTestImage(t, routes, "team/app", arch, "2025-01-01T00:00:00Z", false)
				child := routes["/v2/team/app/manifests/"+arch]
				var m v1.Manifest
				require.NoError(t, json.Unmarshal(child.body, &m))
				if artifact {
					// Artifact indexes scan all children, deduplicating shared blobs.
					m.Config.MediaType = "application/vnd.oci.empty.v1+json"
					if i == 1 {
						want += m.Config.Size + m.Layers[0].Size
						first := routes["/v2/team/app/manifests/amd64"]
						var shared v1.Manifest
						require.NoError(t, json.Unmarshal(first.body, &shared))
						m.Layers = append(m.Layers, shared.Layers...)
					}
					var err error
					child.body, err = json.Marshal(m)
					require.NoError(t, err)
					routes["/v2/team/app/manifests/"+arch] = child
				}
				if i == 0 {
					want = m.Config.Size + m.Layers[0].Size
				}
				digest, size, err := v1.SHA256(bytes.NewReader(child.body))
				require.NoError(t, err)
				routes["/v2/team/app/manifests/"+digest.String()] = child
				d := v1.Descriptor{MediaType: child.mediaType, Digest: digest, Size: size}
				if !artifact {
					d.Platform = &v1.Platform{OS: "linux", Architecture: arch}
				}
				children = append(children, d)
			}
			// Only the first platform is selected for an ordinary image. An
			// artifact index includes both children and counts their shared layer once.
			index, err := json.Marshal(v1.IndexManifest{SchemaVersion: 2, MediaType: registrytypes.OCIImageIndex, Manifests: children})
			require.NoError(t, err)
			routes["/v2/team/app/manifests/stable"] = dockerTestResponse{registrytypes.OCIImageIndex, index}
			var gets, heads atomic.Int64
			server := dockerSizeTestServer(routes, &gets, &heads)
			defer server.Close()
			plainHTTP := false
			registry, err := NewDockerRegistryEnumerator(server.Listener.Addr().String(), false, &plainHTTP, Config{})
			require.NoError(t, err)
			src, err := pullDockerImage(t.Context(), registry.puller, registry.registry.Repo("team/app").Tag("stable"))
			require.NoError(t, err)
			got, err := dockerCompressedSize(t.Context(), src)
			require.NoError(t, err)
			require.Equal(t, want, got)
			require.Zero(t, gets.Load())
		})
	}
}

func TestDockerCompressedSizeRejectsInvalidMetadata(t *testing.T) {
	hash, _, err := v1.SHA256(strings.NewReader("blob"))
	require.NoError(t, err)
	other, _, err := v1.SHA256(strings.NewReader("other"))
	require.NoError(t, err)
	for _, tc := range []struct{ name, raw, message string }{
		{"negative", fmt.Sprintf(`{"layers":[{"digest":%q,"size":-1}]}`, hash), "negative"},
		{"inconsistent", fmt.Sprintf(`{"layers":[{"digest":%q,"size":1},{"digest":%q,"size":2}]}`, hash, hash), "inconsistent"},
		{"overflow", fmt.Sprintf(`{"layers":[{"digest":%q,"size":%d},{"digest":%q,"size":1}]}`, hash, math.MaxInt64, other), "overflows"},
		{"missing digest", `{"layers":[{"size":1}]}`, "missing blob digest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := dockerCompressedSize(t.Context(), &imageSource{Artifact: &dockerArtifact{Raw: []byte(tc.raw)}})
			require.ErrorContains(t, err, tc.message)
		})
	}
}

func TestDockerRegistrySizeLimit(t *testing.T) {
	routes := map[string]dockerTestResponse{
		"/v2/":                   {body: []byte("{}")},
		"/v2/_catalog":           {body: []byte(`{"repositories":["team/app"]}`)},
		"/v2/team/app/tags/list": {body: []byte(`{"tags":["stable"]}`)},
	}
	addDockerTestImage(t, routes, "team/app", "stable", "2025-01-01T00:00:00Z", false)
	var manifest v1.Manifest
	require.NoError(t, json.Unmarshal(routes["/v2/team/app/manifests/stable"].body, &manifest))
	size := manifest.Config.Size + manifest.Layers[0].Size
	for _, limit := range []int64{size - 1, size, 0} {
		t.Run(fmt.Sprintf("limit=%d", limit), func(t *testing.T) {
			var gets, heads atomic.Int64
			server := dockerSizeTestServer(routes, &gets, &heads)
			defer server.Close()
			plainHTTP := false
			registry, err := NewDockerRegistryEnumerator(server.Listener.Addr().String(), false, &plainHTTP, Config{})
			require.NoError(t, err)
			registry.ScanAllTags, registry.MaxImageBytes = true, limit
			var progress []string
			registry.ProgressFunc = func(format string, args ...any) { progress = append(progress, fmt.Sprintf(format, args...)) }
			contents := dockerTestLayerContents(t, registry)
			if limit > 0 && limit < size {
				require.Empty(t, contents)
				require.Zero(t, gets.Load(), "oversized images must be skipped before even downloading config")
				require.Contains(t, progress, "Scanned 0 images; skipped 1 oversized images")
			} else {
				require.Equal(t, []string{"team/app:stable"}, contents)
				require.Positive(t, gets.Load())
			}
			require.Contains(t, progress, "1/1 images processed")
		})
	}
}

func TestDockerRegistryZIPSizeLimit(t *testing.T) {
	routes := make(map[string]dockerTestResponse)
	addDockerTestImage(t, routes, "team/app", "stable", "2025-01-01T00:00:00Z", false)
	entries := make(map[string][]byte)
	var size int64
	for route, response := range routes {
		if _, digest, ok := strings.Cut(route, "/blobs/"); ok {
			hash, err := v1.NewHash(digest)
			require.NoError(t, err)
			entries[registryZIPBlobPath(hash)] = response.body
			size += int64(len(response.body))
		}
	}
	manifest := routes["/v2/team/app/manifests/stable"].body
	digest, _, err := v1.SHA256(bytes.NewReader(manifest))
	require.NoError(t, err)
	entries[registryZIPBlobPath(digest)] = manifest
	entries["Layers/docker/registry/v2/repositories/team/app/_manifests/tags/stable/current/link"] = []byte(digest.String())
	filename := writeDockerRegistryZIPFixture(t, entries, false)
	reader, err := zip.OpenReader(filename)
	require.NoError(t, err)
	defer reader.Close()
	archive, err := indexDockerRegistryZIP(t.Context(), reader.File)
	require.NoError(t, err)
	got, err := archive.compressedSize(t.Context(), digest)
	require.NoError(t, err)
	require.Equal(t, size, got, "count registry blob bytes, independent of ZIP compression")
	for _, limit := range []int64{size - 1, size, 0} {
		t.Run(fmt.Sprintf("limit=%d", limit), func(t *testing.T) {
			image := NewDockerImageEnumerator(filename, Config{})
			image.RegistryMaxImageBytes = limit
			var callbacks atomic.Int64
			err := image.Enumerate(t.Context(), func([]byte, types.BlobID, types.Provenance) error { callbacks.Add(1); return nil })
			require.NoError(t, err)
			if limit > 0 && limit < size {
				require.Zero(t, callbacks.Load())
			} else {
				require.Positive(t, callbacks.Load())
			}
		})
	}
}

func dockerSizeTestServer(routes map[string]dockerTestResponse, gets, heads *atomic.Int64) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/blobs/") {
			if r.Method == http.MethodHead {
				heads.Add(1)
			} else {
				gets.Add(1)
			}
		}
		response, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", string(response.mediaType))
		w.Header().Set("Content-Length", fmt.Sprint(len(response.body)))
		if r.Method != http.MethodHead {
			_, _ = w.Write(response.body)
		}
	}))
}
