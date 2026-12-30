package enum

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/static"
	registrytypes "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

// addSkipTestImage adds an image with the given layer tarballs.
func addSkipTestImage(t *testing.T, routes map[string]dockerTestResponse, tag string, layers ...[]byte) {
	t.Helper()
	root := "/v2/team/app"
	add := func(body []byte, mediaType registrytypes.MediaType) v1.Descriptor {
		digest, size, err := v1.SHA256(bytes.NewReader(body))
		require.NoError(t, err)
		routes[root+"/blobs/"+digest.String()] = dockerTestResponse{body: body}
		return v1.Descriptor{MediaType: mediaType, Digest: digest, Size: size}
	}
	manifest := v1.Manifest{SchemaVersion: 2, MediaType: registrytypes.OCIManifestSchema1}
	config := v1.ConfigFile{Architecture: "amd64", OS: "linux", Author: tag, RootFS: v1.RootFS{Type: "layers"}}
	for _, layer := range layers {
		d := add(layer, registrytypes.OCIUncompressedLayer)
		manifest.Layers = append(manifest.Layers, d)
		config.RootFS.DiffIDs = append(config.RootFS.DiffIDs, d.Digest)
	}
	raw, err := json.Marshal(config)
	require.NoError(t, err)
	manifest.Config = add(raw, registrytypes.OCIConfigJSON)
	raw, err = json.Marshal(manifest)
	require.NoError(t, err)
	routes[root+"/manifests/"+tag] = dockerTestResponse{mediaType: registrytypes.OCIManifestSchema1, body: raw}
}

// A bulk scan skips an image it cannot read, still reads the layers that image
// shares with others, and reports what it skipped.
func TestDockerBulkScanSkipsUnreadableImages(t *testing.T) {
	routes := map[string]dockerTestResponse{
		"/v2/":                   {body: []byte("{}")},
		"/v2/_catalog":           {body: []byte(`{"repositories":["team/app"]}`)},
		"/v2/team/app/tags/list": {body: []byte(`{"tags":["a-bad","b-good","c-bad","d-good"]}`)},
	}
	broken := bytes.Repeat([]byte("not a tar "), 200)
	shared := buildTar(t, map[string][]byte{"shared.txt": []byte("shared-secret")})
	other := buildTar(t, map[string][]byte{"other.txt": []byte("other-secret")})
	addSkipTestImage(t, routes, "a-bad", broken, shared)
	addSkipTestImage(t, routes, "b-good", shared)
	addSkipTestImage(t, routes, "c-bad", other, broken)
	addSkipTestImage(t, routes, "d-good", other, shared)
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
	host := server.Listener.Addr().String()
	open := func(allTags bool, workers int) *DockerRegistryEnumerator {
		target := host
		if allTags {
			target += "/team/app"
		}
		plainHTTP := false
		registry, err := NewDockerRegistryEnumerator(target, allTags, &plainHTTP, Config{NumReaders: workers})
		require.NoError(t, err)
		registry.ScanAllTags, registry.ImageWorkers = !allTags, workers
		return registry
	}

	for _, allTags := range []bool{false, true} { // --docker-scan-all, --docker-all-tags
		for _, workers := range []int{1, 4} {
			for range 10 { // The images race for the shared layers.
				registry := open(allTags, workers)
				var mu sync.Mutex
				paths := map[string]bool{}
				record := func(prov types.Provenance) error {
					mu.Lock()
					defer mu.Unlock()
					paths[prov.Path()] = true
					return nil
				}
				var completed sync.Map
				registry.LayerState = &DockerLayerState{Complete: func(_ context.Context, key string) error { completed.Store(key, true); return nil }}
				require.NoError(t, registry.EnumerateWithDuplicates(t.Context(),
					func(_ []byte, _ types.BlobID, prov types.Provenance) error { return record(prov) },
					func(_ types.BlobID, _ int64, prov types.Provenance) error { return record(prov) }))
				var skipped []string
				for _, image := range registry.SkippedImages() {
					skipped = append(skipped, image.Image)
					require.ErrorContains(t, image.Err, "reading docker layer")
				}
				require.ElementsMatch(t, []string{host + "/team/app:a-bad", host + "/team/app:c-bad"}, skipped)
				found := func(tag, file string) bool {
					for path := range paths {
						if strings.Contains(path, ":"+tag+"/") && strings.HasSuffix(path, file) {
							return true
						}
					}
					return false
				}
				require.True(t, found("b-good", "shared.txt"))
				require.True(t, found("d-good", "shared.txt"))
				require.True(t, found("d-good", "other.txt"))
				manifests := 0
				completed.Range(func(key, _ any) bool {
					if strings.HasPrefix(key.(string), "manifest:") {
						manifests++
					}
					return true
				})
				require.Equal(t, 2, manifests, "a skipped image must be scanned again")
			}
		}
	}

	t.Run("scan errors are fatal", func(t *testing.T) {
		failure := errors.New("datastore is full")
		registry := open(false, 2)
		err := registry.EnumerateWithDuplicates(t.Context(),
			func([]byte, types.BlobID, types.Provenance) error { return failure },
			func(types.BlobID, int64, types.Provenance) error { return nil })
		require.ErrorIs(t, err, failure)
		require.Empty(t, registry.SkippedImages())
	})
}

func TestDockerSkipImageStopsWhenRegistryIsUnreachable(t *testing.T) {
	registry := &DockerRegistryEnumerator{}
	reset := fmt.Errorf("reading: %w", io.ErrUnexpectedEOF)
	for range dockerNetworkFailureMax - 1 {
		require.NoError(t, registry.skipImage(t.Context(), "image", reset))
	}
	registry.skips.succeeded()
	for range dockerNetworkFailureMax - 1 {
		require.NoError(t, registry.skipImage(t.Context(), "image", reset))
	}
	require.NoError(t, registry.skipImage(t.Context(), "image", errors.New("malformed")))
	require.ErrorIs(t, registry.skipImage(t.Context(), "image", reset), io.ErrUnexpectedEOF)
}

func TestOversizedFilesAreCounted(t *testing.T) {
	large := bytes.Repeat([]byte("x"), 200)
	var oversized atomic.Int64
	config := Config{MaxFileSize: 100, Oversized: &oversized}

	image := NewDockerImageEnumerator("fixture", config)
	layer := buildTar(t, map[string][]byte{"large.txt": large, "small.txt": []byte("small")})
	image.openFunc = func(context.Context, string) (*imageSource, error) {
		return schedulingImage(t, static.NewLayer(layer, registrytypes.OCIUncompressedLayer)), nil
	}
	require.Equal(t, []string{"small"}, dockerTestLayerContents(t, image))
	require.Equal(t, int64(1), oversized.Load())

	// A committed file is counted once, not again in the working tree.
	oversized.Store(0)
	dir := t.TempDir()
	git := func(args ...string) {
		out, err := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...).CombinedOutput()
		require.NoError(t, err, string(out))
	}
	git("init", "-q")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "committed.txt"), large, 0o600))
	git("add", ".")
	git("commit", "-qm", "large")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "untracked.txt"), append(large, 'y'), 0o600))
	config.Root = dir
	require.NoError(t, NewGitTreeEnumerator(config).Enumerate(t.Context(), func([]byte, types.BlobID, types.Provenance) error { return nil }))
	require.Equal(t, int64(2), oversized.Load())
}
