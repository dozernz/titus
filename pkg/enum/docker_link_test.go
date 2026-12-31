package enum

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

// Every image with a layer that an earlier scan completed is linked to it, also
// when several images of one run share it. Layers read in this run are not.
func TestDockerSkippedLayersAreLinked(t *testing.T) {
	routes := map[string]dockerTestResponse{
		"/v2/":                   {body: []byte("{}")},
		"/v2/_catalog":           {body: []byte(`{"repositories":["team/app"]}`)},
		"/v2/team/app/tags/list": {body: []byte(`{"tags":["a","b","c"]}`)},
	}
	known := buildTar(t, map[string][]byte{"known.txt": []byte("known")})
	fresh := buildTar(t, map[string][]byte{"fresh.txt": []byte("fresh")})
	addSkipTestImage(t, routes, "a", known)
	addSkipTestImage(t, routes, "b", known, fresh)
	addSkipTestImage(t, routes, "c", fresh)
	var knownDigest string
	for route, response := range routes {
		if string(response.body) == string(known) {
			knownDigest = route[strings.LastIndex(route, "/")+1:]
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", string(response.mediaType))
		_, _ = w.Write(response.body)
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	for _, workers := range []int{1, 4} {
		plainHTTP := false
		registry, err := NewDockerRegistryEnumerator(host, false, &plainHTTP, Config{NumReaders: workers})
		require.NoError(t, err)
		registry.ScanAllTags, registry.ImageWorkers = true, workers
		var mu sync.Mutex
		var linked []string
		registry.LayerState = &DockerLayerState{
			Skip: func(_ context.Context, digest string) (bool, error) { return digest == knownDigest, nil },
			Link: func(_ context.Context, path string) error {
				mu.Lock()
				defer mu.Unlock()
				linked = append(linked, path)
				return nil
			},
		}
		require.NoError(t, registry.EnumerateWithDuplicates(t.Context(),
			func([]byte, types.BlobID, types.Provenance) error { return nil },
			func(types.BlobID, int64, types.Provenance) error { return nil }))
		image := "docker://" + host + "/team/app:"
		require.ElementsMatch(t, []string{image + "a/" + knownDigest, image + "b/" + knownDigest}, linked)
	}
}
