package main

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDockerScanArtifactFindings(t *testing.T) {
	payload := []byte(locTestSecret + "\n")
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(payload))
	manifest := fmt.Sprintf(`{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","artifactType":"application/example","blobs":[{"mediaType":"text/plain","digest":%q,"size":%d}]}`, digest, len(payload))
	var downloads atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body []byte
		switch {
		case r.URL.Path == "/v2/":
			body = []byte("{}")
		case r.URL.Path == "/v2/_catalog":
			body = []byte(`{"repositories":["team/artifact"]}`)
		case strings.HasSuffix(r.URL.Path, "/tags/list"):
			body = []byte(`{"tags":["a","b"]}`)
		case strings.Contains(r.URL.Path, "/manifests/"):
			if !strings.Contains(r.Header.Get("Accept"), "application/vnd.oci.artifact.manifest.v1+json") {
				http.Error(w, "artifact Accept header missing", http.StatusNotAcceptable)
				return
			}
			w.Header().Set("Content-Type", "application/vnd.oci.artifact.manifest.v1+json")
			body = []byte(manifest)
		case strings.HasSuffix(r.URL.Path, "/blobs/"+digest):
			body = payload
			downloads.Add(1)
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		_, _ = w.Write(body)
	}))
	defer server.Close()
	oldAll, oldIncremental := scanDockerScanAll, scanIncremental
	t.Cleanup(func() { scanDockerScanAll, scanIncremental = oldAll, oldIncremental })
	scanDockerScanAll, scanIncremental = true, false
	matches := scanJSONMatches(t, scanForTest(t, server.Listener.Addr().String(), ":memory:", "json", false))
	require.Len(t, matches, 1)
	require.Len(t, matches[0].Locations, 2)
	require.Equal(t, int64(1), downloads.Load())
}
