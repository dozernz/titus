package enum

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	registrytypes "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

// Files pushed with an image config that lists no diff IDs are read as files,
// and layers of such an image are still read as layers.
func TestDockerImageWithoutDiffIDs(t *testing.T) {
	routes := map[string]dockerTestResponse{"/v2/": {body: []byte("{}")}}
	root := "/v2/team/disk"
	addBlob := func(body []byte, title string) v1.Descriptor {
		digest, size, err := v1.SHA256(bytes.NewReader(body))
		require.NoError(t, err)
		routes[root+"/blobs/"+digest.String()] = dockerTestResponse{body: body}
		d := v1.Descriptor{MediaType: registrytypes.OCIUncompressedLayer, Digest: digest, Size: size}
		if title != "" {
			d.Annotations = map[string]string{"org.opencontainers.image.title": title}
		}
		return d
	}
	config := addBlob([]byte(`{"architecture": "amd64", "os": "linux"}`), "")
	config.MediaType = registrytypes.OCIConfigJSON
	disk := addBlob(append([]byte("vhdxfile"), make([]byte, 4096)...), "image.vhdx")
	sbom := addBlob([]byte(`{"token":"sbom-secret"}`), "image.vhdx.spdx.json")
	layer := addBlob(buildTar(t, map[string][]byte{"run.txt": []byte("layer-secret")}), "")
	for tag, layers := range map[string][]v1.Descriptor{
		"files": {disk, sbom}, "files-again": {disk, sbom}, "layers": {layer}, "layers-again": {layer},
	} {
		manifest, err := json.Marshal(v1.Manifest{SchemaVersion: 2, MediaType: registrytypes.OCIManifestSchema1, Config: config, Layers: layers})
		require.NoError(t, err)
		routes[root+"/manifests/"+tag] = dockerTestResponse{mediaType: registrytypes.OCIManifestSchema1, body: manifest}
	}
	routes[root+"/tags/list"] = dockerTestResponse{body: []byte(`{"name":"team/disk","tags":["files","files-again","layers","layers-again"]}`)}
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

	plainHTTP := false
	for tag, want := range map[string]string{"files": `{"token":"sbom-secret"}`, "layers": "layer-secret"} {
		image := NewDockerImageEnumerator(server.Listener.Addr().String()+"/team/disk:"+tag, Config{})
		image.RegistryTLS = &plainHTTP
		require.Equal(t, []string{want}, dockerTestLayerContents(t, image), tag)
	}

	// The shared layer cache takes the same path.
	registry, err := NewDockerRegistryEnumerator(server.Listener.Addr().String()+"/team/disk", true, &plainHTTP, Config{})
	require.NoError(t, err)
	registry.ScanAllTags = true
	var visited, repeated atomic.Int64
	require.NoError(t, registry.EnumerateWithDuplicates(t.Context(),
		func([]byte, types.BlobID, types.Provenance) error { visited.Add(1); return nil },
		func(types.BlobID, int64, types.Provenance) error { repeated.Add(1); return nil }))
	require.Positive(t, visited.Load())
	require.Positive(t, repeated.Load())
}
