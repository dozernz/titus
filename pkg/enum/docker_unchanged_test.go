package enum

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

func testDigest(content []byte) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(content))
}

func TestDockerUnchangedImages(t *testing.T) {
	routes := map[string]dockerTestResponse{"/v2/": {body: []byte("{}")}}
	_, children, manifests := addDockerTestPlatforms(t, routes)
	// "same" is a second tag for the manifest of "amd64".
	routes["/v2/team/app/manifests/same"] = routes["/v2/team/app/manifests/amd64"]
	routes["/v2/team/app/tags/list"] = dockerTestResponse{body: []byte(`{"tags":["amd64","same","stable"]}`)}
	armConfig := "/v2/team/app/blobs/" + manifests["arm64"].Config.Digest.String()
	amdConfig := "/v2/team/app/blobs/" + manifests["amd64"].Config.Digest.String()

	var mu sync.Mutex
	requests := map[string]int{}
	noHead, hidden := false, armConfig
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if strings.Contains(r.URL.Path, "/manifests/") || strings.Contains(r.URL.Path, "/blobs/") {
			requests[r.Method+" "+r.URL.Path]++
		}
		response, ok := routes[r.URL.Path]
		if !ok || r.URL.Path == hidden {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodHead && noHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", string(response.mediaType))
		if strings.Contains(r.URL.Path, "/manifests/") {
			w.Header().Set("Docker-Content-Digest", testDigest(response.body))
		}
		_, _ = w.Write(response.body)
	}))
	defer server.Close()

	done := map[string]bool{}
	scan := func(allTags, allPlatforms bool) map[string]int {
		t.Helper()
		mu.Lock()
		clear(requests)
		mu.Unlock()
		plainHTTP := false
		target := server.Listener.Addr().String()
		if allTags {
			target += "/team/app"
		}
		registry, err := NewDockerRegistryEnumerator(target, allTags, &plainHTTP, Config{DockerAllPlatforms: allPlatforms})
		require.NoError(t, err)
		registry.ScanAllTags = !allTags
		registry.ImageWorkers = 1
		var state sync.Mutex
		lookup := func(_ context.Context, key string) (bool, error) {
			state.Lock()
			defer state.Unlock()
			return done[key], nil
		}
		registry.LayerState = &DockerLayerState{Scanned: lookup, Skip: lookup, Complete: func(_ context.Context, key string) error {
			state.Lock()
			defer state.Unlock()
			done[key] = true
			return nil
		}}
		ignore := func(types.BlobID, int64, types.Provenance) error { return nil }
		require.NoError(t, registry.EnumerateWithDuplicates(t.Context(), func([]byte, types.BlobID, types.Provenance) error { return nil }, ignore))
		mu.Lock()
		defer mu.Unlock()
		got := map[string]int{}
		for k, v := range requests {
			got[k] = v
		}
		return got
	}

	first := scan(false, false)
	for request := range first {
		require.False(t, strings.HasPrefix(request, "HEAD "), "nothing is recorded yet, so tags must not be checked: %s", request)
	}
	require.LessOrEqual(t, first["GET "+amdConfig], 2, "tags sharing a manifest must share its config")

	// The arm64 config was unavailable, so only the index is tried again.
	hidden = ""
	second := scan(false, false)
	require.Equal(t, 1, second["GET /v2/team/app/manifests/stable"])
	require.Equal(t, 1, second["GET "+armConfig])
	require.Zero(t, second["GET /v2/team/app/manifests/amd64"])
	require.Zero(t, second["GET /v2/team/app/manifests/same"])

	heads := map[string]int{"HEAD /v2/team/app/manifests/amd64": 1, "HEAD /v2/team/app/manifests/same": 1, "HEAD /v2/team/app/manifests/stable": 1}
	require.Equal(t, heads, scan(false, false))
	require.Equal(t, heads, scan(true, false))

	// Other coverage needs another look, once.
	require.Equal(t, 1, scan(false, true)["GET /v2/team/app/manifests/"+children["arm64"].Digest.String()])
	require.Equal(t, heads, scan(false, true))

	// A moved tag is fetched again.
	routes["/v2/team/app/manifests/same"] = routes["/v2/team/app/manifests/arm64"]
	require.Equal(t, 1, scan(false, false)["GET /v2/team/app/manifests/same"])
	require.Equal(t, heads, scan(false, false))

	noHead = true
	fallback := scan(false, false)
	require.Equal(t, 1, fallback["GET /v2/team/app/manifests/amd64"])
	require.Equal(t, 1, fallback["HEAD /v2/team/app/manifests/amd64"])
	require.Zero(t, fallback["HEAD /v2/team/app/manifests/same"])
}
