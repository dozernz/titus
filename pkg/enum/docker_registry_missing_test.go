package enum

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestDockerRegistryMissingTags(t *testing.T) {
	routes := map[string]dockerTestResponse{
		"/v2/":                   {body: []byte("{}")},
		"/v2/_catalog":           {body: []byte(`{"repositories":["team/app"]}`)},
		"/v2/team/app/tags/list": {body: []byte(`{"tags":["a-missing","m-valid","z-valid"]}`)},
	}
	addDockerTestImage(t, routes, "team/app", "m-valid", "2024-01-01T00:00:00Z", false)
	addDockerTestImage(t, routes, "team/app", "z-valid", "2025-01-01T00:00:00Z", false)
	var missingBlobs atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/team/app/manifests/a-missing" || (missingBlobs.Load() && strings.Contains(r.URL.Path, "/blobs/")) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprint(w, `{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest tagged by \"a-missing\" is not found","detail":{"Tag":"a-missing"}}]}`)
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
	for _, mode := range []string{"scan-all", "all-tags", "all-images"} {
		for _, workers := range []int{1, 3} {
			t.Run(fmt.Sprintf("%s/workers=%d", mode, workers), func(t *testing.T) {
				plainHTTP := false
				target := server.Listener.Addr().String()
				if mode == "all-tags" {
					target += "/team/app"
				}
				registry, err := NewDockerRegistryEnumerator(target, mode == "all-tags", &plainHTTP, Config{})
				require.NoError(t, err)
				registry.ScanAllTags, registry.ImageWorkers = mode == "scan-all", workers
				var warnings, progress []string
				registry.WarnFunc = func(f string, a ...any) { warnings = append(warnings, fmt.Sprintf(f, a...)) }
				registry.ProgressFunc = func(f string, a ...any) { progress = append(progress, fmt.Sprintf(f, a...)) }
				expected := []string{"team/app:m-valid", "team/app:z-valid"}
				if mode == "all-images" {
					expected = expected[1:]
				}
				require.ElementsMatch(t, expected, dockerTestLayerContents(t, registry))
				require.Contains(t, strings.Join(warnings, "\n"), "Skipping unavailable tag "+server.Listener.Addr().String()+"/team/app:a-missing")
				if mode == "scan-all" {
					require.Contains(t, progress, "3/3 images processed")
					require.Contains(t, warnings, "Scanned 2 images; skipped 1 unavailable tag manifests")
					registry.ImageLimit = 1
					warnings = nil
					progress = nil
					require.Empty(t, dockerTestLayerContents(t, registry))
					require.Contains(t, progress, "1/1 images processed")
					require.Contains(t, warnings, "Scanned 0 images; skipped 1 unavailable tag manifests")
				}
			})
		}
	}
	t.Run("timestamp-ranked missing newest tag", func(t *testing.T) {
		plainHTTP := false
		registry, err := NewDockerRegistryEnumerator(server.Listener.Addr().String(), false, &plainHTTP, Config{})
		require.NoError(t, err)
		var contents []string
		err = registry.scanNewestTag(t.Context(), registry.registry.Repo("team/app"), []DockerTag{
			{Name: "a-missing", Timestamp: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)},
			{Name: "z-valid", Timestamp: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)},
		}, func(content []byte, _ types.BlobID, prov types.Provenance) error {
			if _, ok := prov.(types.ArchiveProvenance); ok {
				contents = append(contents, string(content))
			}
			return nil
		}, nil)
		require.NoError(t, err)
		require.Equal(t, []string{"team/app:z-valid"}, contents)
	})
	t.Run("missing config skips the image", func(t *testing.T) {
		missingBlobs.Store(true)
		defer missingBlobs.Store(false)
		plainHTTP := false
		registry, err := NewDockerRegistryEnumerator(server.Listener.Addr().String(), false, &plainHTTP, Config{})
		require.NoError(t, err)
		registry.ScanAllTags = true
		err = registry.Enumerate(t.Context(), func([]byte, types.BlobID, types.Provenance) error { return nil })
		require.NoError(t, err)
		skipped := registry.SkippedImages()
		require.Len(t, skipped, 2)
		require.NotErrorIs(t, skipped[0].Err, errDockerTagMissing)
	})
	// An explicit request for a missing image must still return its error.
	image := NewDockerImageEnumerator(server.Listener.Addr().String()+"/team/app:a-missing", Config{})
	plainHTTP := false
	image.RegistryTLS = &plainHTTP
	err := image.Enumerate(t.Context(), func([]byte, types.BlobID, types.Provenance) error { return nil })
	require.ErrorIs(t, err, errDockerTagMissing)
}

func TestDockerTagManifestErrorScope(t *testing.T) {
	tag, err := name.NewTag("registry.example.com/team/app:missing")
	require.NoError(t, err)
	digest := tag.Context().Digest("sha256:" + strings.Repeat("a", 64))
	missing := &transport.Error{StatusCode: 404, Errors: []transport.Diagnostic{{Code: transport.ManifestUnknownErrorCode, Message: `manifest tagged by "missing" is not found`, Detail: map[string]string{"Tag": "missing"}}}}
	require.ErrorIs(t, dockerTagManifestError(tag, missing), errDockerTagMissing)
	require.NotErrorIs(t, dockerTagManifestError(digest, missing), errDockerTagMissing, "missing referenced manifests must not be skipped")
	artifactNegotiation := &transport.Error{StatusCode: 404, Errors: []transport.Diagnostic{{Code: transport.ManifestUnknownErrorCode, Message: "OCI artifact found, but accept header does not support OCI artifacts"}}}
	require.NotErrorIs(t, dockerTagManifestError(tag, artifactNegotiation), errDockerTagMissing, "artifact retrieval failures must not be mislabeled as stale tags")
	for _, tc := range []struct {
		status int
		code   transport.ErrorCode
	}{{401, transport.UnauthorizedErrorCode}, {403, transport.DeniedErrorCode}, {429, transport.ManifestUnknownErrorCode}, {503, transport.ManifestUnknownErrorCode}, {404, transport.BlobUnknownErrorCode}} {
		response := &transport.Error{StatusCode: tc.status, Errors: []transport.Diagnostic{{Code: tc.code}}}
		require.NotErrorIs(t, dockerTagManifestError(tag, response), errDockerTagMissing)
	}
	require.NotErrorIs(t, dockerTagManifestError(tag, errors.New("MANIFEST_UNKNOWN: connection lost")), errDockerTagMissing)
}
