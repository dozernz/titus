package enum

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	registrytypes "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestDockerLegacyArtifactPayloads(t *testing.T) {
	for _, mislabelled := range []bool{false, true} {
		t.Run(fmt.Sprintf("mislabelled-tar=%t", mislabelled), func(t *testing.T) {
			routes := map[string]dockerTestResponse{"/v2/": {body: []byte("{}")}}
			payload := []byte(`{"critical":{"identity":{"docker-reference":"example"}},"optional":{"token":"test-secret"}}` + strings.Repeat(" ", 2048))
			diffID, _, err := v1.SHA256(bytes.NewReader(payload))
			require.NoError(t, err)
			config, _ := json.Marshal(v1.ConfigFile{Architecture: "amd64", OS: "linux", RootFS: v1.RootFS{Type: "layers", DiffIDs: []v1.Hash{diffID}}})
			configID, configSize, err := v1.SHA256(bytes.NewReader(config))
			require.NoError(t, err)
			root := "/v2/team/app"
			routes[root+"/blobs/"+configID.String()] = dockerTestResponse{body: config}
			payloadID, payloadSize, err := v1.SHA256(bytes.NewReader(payload))
			require.NoError(t, err)
			mediaType := registrytypes.MediaType("application/vnd.dev.cosign.simplesigning.v1+json")
			if mislabelled {
				payloadID, payloadSize = addDockerTestLayer(t, routes, root, payload)
				mediaType = registrytypes.OCILayer
			} else {
				routes[root+"/blobs/"+payloadID.String()] = dockerTestResponse{body: payload}
			}
			manifest, _ := json.Marshal(v1.Manifest{SchemaVersion: 2, MediaType: registrytypes.DockerManifestSchema2, Config: v1.Descriptor{Digest: configID, Size: configSize, MediaType: registrytypes.DockerConfigJSON}, Layers: []v1.Descriptor{{Digest: payloadID, Size: payloadSize, MediaType: mediaType}}})
			manifestID, size, err := v1.SHA256(bytes.NewReader(manifest))
			require.NoError(t, err)
			routes[root+"/manifests/direct"] = dockerTestResponse{mediaType: registrytypes.DockerManifestSchema2, body: manifest}
			routes[root+"/manifests/"+manifestID.String()] = routes[root+"/manifests/direct"]
			index, _ := json.Marshal(v1.IndexManifest{SchemaVersion: 2, MediaType: registrytypes.OCIImageIndex, Manifests: []v1.Descriptor{{Digest: manifestID, Size: size, MediaType: registrytypes.DockerManifestSchema2, Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}}})
			routes[root+"/manifests/indexed"] = dockerTestResponse{mediaType: registrytypes.OCIImageIndex, body: index}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			for _, tag := range []string{"direct", "indexed"} {
				image := NewDockerImageEnumerator(server.Listener.Addr().String()+"/team/app:"+tag, Config{})
				plainHTTP := false
				image.RegistryTLS = &plainHTTP
				hits := 0
				err := image.Enumerate(t.Context(), func(content []byte, _ types.BlobID, prov types.Provenance) error {
					if bytes.Equal(content, payload) {
						hits++
						require.Contains(t, prov.Path(), "team/app:"+tag)
					}
					return nil
				})
				require.NoError(t, err)
				require.Equal(t, 1, hits)
			}
		})
	}
}

func TestDockerJSONFallbackPreservesInvalidTarErrors(t *testing.T) {
	image := NewDockerImageEnumerator("test", Config{})
	for _, data := range []string{strings.Repeat("not a tar", 100), `{"incomplete":`} {
		err := image.processLayer(context.Background(), "layer", strings.NewReader(data), func([]byte, types.BlobID, types.Provenance) error {
			t.Fatal("invalid data must not be emitted")
			return nil
		})
		require.Error(t, err)
	}
	raw := buildTar(t, map[string][]byte{"first.txt": []byte("content")})
	raw = append(raw[:len(raw)-1024], bytes.Repeat([]byte("x"), 512)...)
	visited := 0
	err := image.processLayer(t.Context(), "layer", bytes.NewReader(raw), func([]byte, types.BlobID, types.Provenance) error { visited++; return nil })
	require.Error(t, err)
	require.Equal(t, 1, visited, "a later invalid tar header must not trigger payload fallback")
}
