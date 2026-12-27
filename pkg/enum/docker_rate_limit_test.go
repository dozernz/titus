package enum

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestDockerRateLimit(t *testing.T) {
	old := dockerRateLimitDelays
	dockerRateLimitDelays = []time.Duration{time.Millisecond, 2 * time.Millisecond, 4 * time.Millisecond, 6 * time.Millisecond}
	t.Cleanup(func() { dockerRateLimitDelays = old })

	for _, allTags := range []bool{false, true} { // --docker-scan-all, --docker-all-tags
		for _, tc := range []struct {
			name   string
			limits int // 429s answered for the first image's config; -1 is every blob
			quit   bool
			images int
		}{{"none", 0, false, 2}, {"recovers", 4, false, 2}, {"skips", 5, false, 1}, {"quits", -1, true, 0}} {
			t.Run(fmt.Sprintf("%s/allTags=%t", tc.name, allTags), func(t *testing.T) {
				routes := map[string]dockerTestResponse{"/v2/": {body: []byte("{}")}}
				for _, tag := range []string{"a", "b", "c", "d"} {
					addDockerTestImage(t, routes, "team/app", tag, "2025-01-01T00:00:00Z", false)
				}
				tags := `{"tags":["a","b"]}`
				if tc.quit {
					tags = `{"tags":["a","b","c","d"]}`
				}
				routes["/v2/team/app/tags/list"] = dockerTestResponse{body: []byte(tags)}
				routes["/v2/_catalog"] = dockerTestResponse{body: []byte(`{"repositories":["team/app"]}`)}
				var mu sync.Mutex
				blobGets := map[string]int{}
				limited := 0
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					defer mu.Unlock()
					if strings.Contains(r.URL.Path, "/blobs/") {
						if tc.limits < 0 || limited < tc.limits {
							limited++
							w.WriteHeader(http.StatusTooManyRequests)
							return
						}
						blobGets[r.URL.Path]++
					}
					response, ok := routes[r.URL.Path]
					if !ok {
						http.NotFound(w, r)
						return
					}
					w.Header().Set("Content-Type", string(response.mediaType))
					_, _ = w.Write(response.body)
				}))
				defer server.Close()
				plainHTTP := false
				target := server.Listener.Addr().String()
				if allTags {
					target += "/team/app"
				}
				registry, err := NewDockerRegistryEnumerator(target, allTags, &plainHTTP, Config{})
				require.NoError(t, err)
				registry.ScanAllTags = !allTags
				registry.ImageWorkers = 1
				var log []string
				registry.ProgressFunc = func(format string, args ...any) { log = append(log, fmt.Sprintf(format, args...)) }
				configs := 0
				err = registry.EnumerateWithDuplicates(t.Context(), func(_ []byte, _ types.BlobID, prov types.Provenance) error {
					if p, ok := prov.(types.ExtendedProvenance); ok && strings.HasSuffix(p.Payload["path"].(string), "/config.json") {
						configs++
					}
					return nil
				}, func(types.BlobID, int64, types.Provenance) error { return nil })
				if tc.quit {
					require.ErrorIs(t, err, errDockerRateLimitQuit)
					require.Equal(t, dockerRateLimitMax+1, limited)
					return
				}
				require.NoError(t, err)
				require.Equal(t, tc.images, configs)
				for path, n := range blobGets {
					if !strings.Contains(string(routes[path].body), `"rootfs"`) {
						require.Equal(t, 1, n, "layer %s was downloaded more than once", path)
					}
				}
				require.Contains(t, strings.Join(log, "\n"), "new layers, reused")
			})
		}
	}
}
