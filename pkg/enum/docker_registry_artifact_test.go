package enum

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	registrytypes "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/stretchr/testify/require"
)

func TestDockerRegistrySkipsArtifacts(t *testing.T) {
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
	addDockerTestImage(t, routes, "team/app", "a-image", "2025-01-01T00:00:00Z", false)
	addDockerTestImage(t, routes, "team/app", "z-image", "2025-01-01T00:00:00Z", false)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/team/app/manifests/m-negotiation" {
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
				require.ElementsMatch(t, []string{"team/app:a-image", "team/app:z-image"}, dockerTestLayerContents(t, registry))
				for _, tag := range []string{"m-negotiation", "n-artifact-manifest", "o-artifact-type"} {
					require.Contains(t, strings.Join(warnings, "\n"), "Skipping OCI artifact tag "+server.Listener.Addr().String()+"/team/app:"+tag)
				}
				if allRepositories {
					require.Contains(t, warnings, "Scanned 2 images; skipped 3 OCI artifact tags")
					require.Contains(t, progress, "5/5 images processed")
				}
			})
		}
	}
}

func TestDockerArtifactResponseClassification(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		code    transport.ErrorCode
		message string
		want    bool
	}{
		{"reported artifact", 404, transport.ManifestUnknownErrorCode, "OCI artifact found, but accept header does not support OCI artifacts", true},
		{"missing manifest", 404, transport.ManifestUnknownErrorCode, "manifest unknown", false},
		{"authorization", 401, transport.UnauthorizedErrorCode, "OCI artifact access denied", false},
		{"server failure", 500, transport.ManifestUnknownErrorCode, "OCI artifact backend failed", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := fmt.Errorf("pulling tag: %w", &transport.Error{StatusCode: tc.status, Errors: []transport.Diagnostic{{Code: tc.code, Message: tc.message}}})
			require.Equal(t, tc.want, isDockerArtifactResponse(err))
		})
	}
	require.False(t, isDockerArtifactResponse(errors.New("OCI artifact timeout")))
}
