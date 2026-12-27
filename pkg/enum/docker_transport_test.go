package enum

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDockerDownloadTransportUsesHTTP1ForBlobs(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/app/blobs/redirected" {
			http.Redirect(w, r, "/storage/object", http.StatusTemporaryRedirect)
			return
		}
		_, _ = io.WriteString(w, r.Proto)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	base := server.Client().Transport.(*http.Transport)
	client := &http.Client{Transport: newDockerDownloadTransport(base)}
	for path, want := range map[string]string{
		"/v2/app/manifests/v1":     "HTTP/2.0",
		"/v2/app/tags/list":        "HTTP/2.0",
		"/v2/app/blobs/sha256:abc": "HTTP/1.1",
		"/v2/app/blobs/redirected": "HTTP/1.1",
	} {
		// The second pass covers a base transport that already used HTTP/2.
		for range 2 {
			resp, err := client.Get(server.URL + path)
			require.NoError(t, err)
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			require.Equal(t, want, string(body), path)
		}
	}

	again := newDockerDownloadTransport(base).(dockerDownloadTransport)
	require.Same(t, client.Transport.(dockerDownloadTransport).downloads, again.downloads)
}
