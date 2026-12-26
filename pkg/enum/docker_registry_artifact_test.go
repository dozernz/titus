package enum

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/praetorian-inc/titus/pkg/types"

	registrytypes "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/stretchr/testify/require"
)

func TestDockerRegistrySupportsArtifacts(t *testing.T) {
	routes := map[string]dockerTestResponse{
		"/v2/":                   {body: []byte("{}")},
		"/v2/_catalog":           {body: []byte(`{"repositories":["team/app"]}`)},
		"/v2/team/app/tags/list": {body: []byte(`{"tags":["a-image","m-negotiation","n-artifact-manifest","o-artifact-type","z-image"]}`)},
		"/v2/team/app/manifests/n-artifact-manifest": {
			mediaType: "application/vnd.oci.artifact.manifest.v1+json",
			body:      []byte(`{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","artifactType":"application/example","blobs":[]}`),
		},
		"/v2/team/app/manifests/o-artifact-type": {
			mediaType: registrytypes.OCIManifestSchema1,
			body:      []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","artifactType":"application/example","config":{"mediaType":"application/vnd.oci.empty.v1+json"},"layers":[]}`),
		},
	}
	root := "/v2/team/app"
	raw := []byte(`{"credential":"artifact-secret"}`)
	digest, size, err := v1.SHA256(bytes.NewReader(raw))
	require.NoError(t, err)
	routes[root+"/blobs/"+digest.String()] = dockerTestResponse{body: raw}
	plain := v1.Descriptor{Digest: digest, Size: size, MediaType: "application/json"}
	config := plain
	archiveDigest, archiveSize := addDockerTestLayer(t, routes, root, buildTar(t, map[string][]byte{"secret.txt": []byte("archived-artifact-secret")}))
	archive := v1.Descriptor{Digest: archiveDigest, Size: archiveSize, MediaType: "application/vnd.cncf.helm.chart.content.v1.tar+gzip", Annotations: map[string]string{"org.opencontainers.image.title": "chart.tar.gz"}}
	legacy, err := json.Marshal(map[string]any{"mediaType": ociArtifactMediaType, "artifactType": "application/example", "blobs": []v1.Descriptor{plain, archive}})
	require.NoError(t, err)
	modern, err := json.Marshal(dockerArtifact{SchemaVersion: 2, MediaType: string(registrytypes.OCIManifestSchema1), ArtifactType: "application/example", Config: config, Layers: []v1.Descriptor{plain, archive}})
	require.NoError(t, err)
	routes[root+"/manifests/n-artifact-manifest"] = dockerTestResponse{mediaType: ociArtifactMediaType, body: legacy}
	routes[root+"/manifests/o-artifact-type"] = dockerTestResponse{mediaType: registrytypes.OCIManifestSchema1, body: modern}
	var children []v1.Descriptor
	for _, manifest := range []dockerTestResponse{routes[root+"/manifests/n-artifact-manifest"], routes[root+"/manifests/o-artifact-type"]} {
		hash, size, err := v1.SHA256(bytes.NewReader(manifest.body))
		require.NoError(t, err)
		routes[root+"/manifests/"+hash.String()] = manifest
		children = append(children, v1.Descriptor{Digest: hash, Size: size, MediaType: manifest.mediaType, ArtifactType: "application/example"})
	}
	index, err := json.Marshal(v1.IndexManifest{SchemaVersion: 2, MediaType: registrytypes.OCIImageIndex, Manifests: children})
	require.NoError(t, err)
	routes[root+"/manifests/index"] = dockerTestResponse{mediaType: registrytypes.OCIImageIndex, body: index}
	routes["/v2/team/app/manifests/m-negotiation"] = routes["/v2/team/app/manifests/n-artifact-manifest"]
	addDockerTestImage(t, routes, "team/app", "a-image", "2025-01-01T00:00:00Z", false)
	addDockerTestImage(t, routes, "team/app", "z-image", "2025-01-01T00:00:00Z", false)
	var mu sync.Mutex
	counts := make(map[string]int)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && strings.Contains(r.URL.Path, "/blobs/") {
			mu.Lock()
			counts[r.URL.Path]++
			mu.Unlock()
		}
		if r.URL.Path == "/v2/team/app/manifests/m-negotiation" && !strings.Contains(r.Header.Get("Accept"), ociArtifactMediaType) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprint(w, `{"errors":[{"code":"MANIFEST_UNKNOWN","message":"OCI artifact found, but accept header does not support OCI artifacts"}]}`)
			return
		}
		response, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", string(response.mediaType))
		w.Header().Set("Content-Length", fmt.Sprint(len(response.body)))
		_, _ = w.Write(response.body)
	}))
	defer server.Close()
	t.Run("single artifact index", func(t *testing.T) {
		image := NewDockerImageEnumerator(server.Listener.Addr().String()+"/team/app:index", Config{})
		plainHTTP := false
		image.RegistryTLS = &plainHTTP
		require.ElementsMatch(t, []string{string(raw), string(raw), "archived-artifact-secret", "archived-artifact-secret"}, dockerTestLayerContents(t, image))
	})
	for _, allRepositories := range []bool{false, true} {
		for _, workers := range []int{1, 3} {
			t.Run(fmt.Sprintf("scanAll=%t/workers=%d", allRepositories, workers), func(t *testing.T) {
				target := server.Listener.Addr().String()
				if !allRepositories {
					target += "/team/app"
				}
				plainHTTP := false
				registry, err := NewDockerRegistryEnumerator(target, !allRepositories, &plainHTTP, Config{})
				require.NoError(t, err)
				registry.ScanAllTags, registry.ImageWorkers = allRepositories, workers
				var warnings, progress []string
				registry.WarnFunc = func(format string, args ...any) { warnings = append(warnings, fmt.Sprintf(format, args...)) }
				registry.ProgressFunc = func(format string, args ...any) { progress = append(progress, fmt.Sprintf(format, args...)) }
				require.ElementsMatch(t, []string{"team/app:a-image", "team/app:z-image", string(raw), string(raw), string(raw), "archived-artifact-secret", "archived-artifact-secret", "archived-artifact-secret"}, dockerTestLayerContents(t, registry))
				require.Empty(t, warnings)
				if allRepositories {
					require.Contains(t, progress, "5/5 images processed")
				}
			})
		}
	}
	t.Run("shared artifact payloads", func(t *testing.T) {
		plainHTTP := false
		registry, err := NewDockerRegistryEnumerator(server.Listener.Addr().String(), false, &plainHTTP, Config{})
		require.NoError(t, err)
		registry.ScanAllTags = true
		var hits []string
		record := func(id types.BlobID, prov types.Provenance) error {
			mu.Lock()
			defer mu.Unlock()
			hits = append(hits, id.Hex()+prov.Path())
			return nil
		}
		visit := func(_ []byte, id types.BlobID, prov types.Provenance) error { return record(id, prov) }
		require.NoError(t, registry.Enumerate(t.Context(), visit))
		expected := hits
		hits = nil
		mu.Lock()
		counts = make(map[string]int)
		mu.Unlock()
		require.NoError(t, registry.EnumerateWithDuplicates(t.Context(), visit, func(id types.BlobID, _ int64, prov types.Provenance) error { return record(id, prov) }))
		require.ElementsMatch(t, expected, hits)
		require.Equal(t, 1, counts[root+"/blobs/"+archiveDigest.String()])
		// Config and payload interpretations are cached separately.
		require.Equal(t, 2, counts[root+"/blobs/"+digest.String()])
	})
	t.Run("registry ZIP", func(t *testing.T) {
		entries := make(map[string][]byte)
		for route, response := range routes {
			if _, value, ok := strings.Cut(route, "/blobs/"); ok {
				hash, err := v1.NewHash(value)
				require.NoError(t, err)
				entries[registryZIPBlobPath(hash)] = response.body
			}
		}
		for tag, rawManifest := range map[string][]byte{"legacy": legacy, "modern": modern} {
			hash, _, err := v1.SHA256(bytes.NewReader(rawManifest))
			require.NoError(t, err)
			entries[registryZIPBlobPath(hash)] = rawManifest
			entries["Layers/docker/registry/v2/repositories/team/app/_manifests/tags/"+tag+"/current/link"] = []byte(hash.String())
		}
		image := NewDockerImageEnumerator(writeDockerRegistryZIPFixture(t, entries, false), Config{})
		require.ElementsMatch(t, []string{string(raw), string(raw), "archived-artifact-secret", "archived-artifact-secret"}, dockerTestLayerContents(t, image))
	})
}
