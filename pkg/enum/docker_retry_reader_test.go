package enum

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

type dockerInterruptedRead struct {
	data    *bytes.Reader
	failure error
}

func (r *dockerInterruptedRead) Read(p []byte) (int, error) {
	n, err := r.data.Read(p)
	if r.data.Len() == 0 {
		return n, r.failure
	}
	return n, err
}
func (r *dockerInterruptedRead) Close() error { return nil }

func TestDockerRetryReader(t *testing.T) {
	data := []byte(strings.Repeat("immutable layer content\n", 1000))
	reset := &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
	opens := 0
	r := newDockerRetryReader(t.Context(), func() (io.ReadCloser, error) {
		opens++
		if opens == 1 {
			return &dockerInterruptedRead{bytes.NewReader(data[:1000]), reset}, nil
		}
		return io.NopCloser(bytes.NewReader(data)), nil
	}, nil).(*dockerRetryReader)
	r.delay = 0
	got, err := io.ReadAll(r)
	require.NoError(t, err)
	require.Equal(t, data, got)
	require.Equal(t, 2, opens)
	require.NoError(t, r.Close())
	for _, failure := range []error{reset, io.ErrUnexpectedEOF} {
		opens = 0
		r := newDockerRetryReader(t.Context(), func() (io.ReadCloser, error) {
			opens++
			return &dockerInterruptedRead{bytes.NewReader(data[:1000]), failure}, nil
		}, nil).(*dockerRetryReader)
		r.delay = 0
		_, err := io.ReadAll(r)
		require.ErrorIs(t, err, failure)
		require.Equal(t, registryRetrySteps, opens)
		require.NoError(t, r.Close())
	}
	for _, failure := range []error{errors.New("digest mismatch"), context.Canceled, context.DeadlineExceeded} {
		opens = 0
		r := newDockerRetryReader(t.Context(), func() (io.ReadCloser, error) { opens++; return nil, failure }, nil)
		_, err := io.ReadAll(r)
		require.ErrorIs(t, err, failure)
		require.Equal(t, 1, opens)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	opens = 0
	rc := newDockerRetryReader(ctx, func() (io.ReadCloser, error) { opens++; return nil, reset }, func(string, ...any) { cancel() })
	_, err = io.ReadAll(rc)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, 1, opens)
}

func TestDockerRetryReaderDoesNotReplayTarMembers(t *testing.T) {
	var buf bytes.Buffer
	writer := tar.NewWriter(&buf)
	for _, name := range []string{"a.txt", "b.txt"} {
		data := []byte(strings.Repeat(name, 400))
		require.NoError(t, writer.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data))}))
		_, err := writer.Write(data)
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	data := buf.Bytes()
	opens := 0
	r := newDockerRetryReader(t.Context(), func() (io.ReadCloser, error) {
		opens++
		if opens == 1 {
			return &dockerInterruptedRead{bytes.NewReader(data[:4000]), syscall.ECONNRESET}, nil
		}
		return io.NopCloser(bytes.NewReader(data)), nil
	}, nil).(*dockerRetryReader)
	r.delay = 0
	var members []string
	image := NewDockerImageEnumerator("registry.example.com/image:tag", Config{})
	err := image.processLayer(t.Context(), "test-layer", r, func(_ []byte, _ types.BlobID, prov types.Provenance) error {
		members = append(members, prov.(types.ArchiveProvenance).MemberPath)
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, []string{"a.txt", "b.txt"}, members)
	require.Equal(t, 2, opens)
	require.NoError(t, r.Close())
}

func TestDockerRegistryRetriesInterruptedLayer(t *testing.T) {
	routes := map[string]dockerTestResponse{
		"/v2/": {body: []byte("{}")}, "/v2/_catalog": {body: []byte(`{"repositories":["team/app"]}`)},
		"/v2/team/app/tags/list": {body: []byte(`{"tags":["latest","stable"]}`)},
	}
	addDockerTestImage(t, routes, "team/app", "latest", "2025-01-01T00:00:00Z", false)
	routes["/v2/team/app/manifests/stable"] = routes["/v2/team/app/manifests/latest"]
	var manifest v1.Manifest
	require.NoError(t, json.Unmarshal(routes["/v2/team/app/manifests/latest"].body, &manifest))
	layerPath := "/v2/team/app/blobs/" + manifest.Layers[0].Digest.String()
	var downloads atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if r.Method == "GET" && r.URL.Path == layerPath && downloads.Add(1) == 1 {
			conn, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nContent-Type: application/octet-stream\r\n\r\n", len(response.body))
			_, _ = rw.Write(response.body[:len(response.body)/2])
			_ = rw.Flush()
			return
		}
		w.Header().Set("Content-Type", string(response.mediaType))
		w.Header().Set("Content-Length", fmt.Sprint(len(response.body)))
		_, _ = w.Write(response.body)
	}))
	defer server.Close()
	plainHTTP := false
	registry, err := NewDockerRegistryEnumerator(server.Listener.Addr().String(), false, &plainHTTP, Config{})
	require.NoError(t, err)
	registry.ScanAllTags = true
	var mu sync.Mutex
	var paths, progress []string
	registry.ProgressFunc = func(f string, a ...any) {
		mu.Lock()
		defer mu.Unlock()
		progress = append(progress, fmt.Sprintf(f, a...))
	}
	record := func(prov types.Provenance) error {
		if _, ok := prov.(types.ArchiveProvenance); ok {
			mu.Lock()
			defer mu.Unlock()
			paths = append(paths, prov.Path())
		}
		return nil
	}
	err = registry.EnumerateWithDuplicates(t.Context(), func(_ []byte, _ types.BlobID, prov types.Provenance) error { return record(prov) }, func(_ types.BlobID, _ int64, prov types.Provenance) error { return record(prov) })
	require.NoError(t, err)
	require.Len(t, paths, 2)
	require.Equal(t, int64(2), downloads.Load())
	require.Contains(t, strings.Join(progress, "\n"), "Retrying interrupted blob stream")
}
