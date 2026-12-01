package enum

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestURLEnumerator_SequentialAndCleanup(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	member, err := zw.Create("inside.txt")
	require.NoError(t, err)
	_, err = member.Write([]byte("inside archive"))
	require.NoError(t, err)
	require.NoError(t, zw.Close())

	var mu sync.Mutex
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		// The preceding download must already be deleted.
		entries, err := os.ReadDir(tmp)
		if err != nil || len(entries) != 0 {
			t.Errorf("temporary downloads still present: %v, %v", entries, err)
		}
		if r.URL.Path == "/second.zip" {
			_, _ = w.Write(archive.Bytes())
		} else {
			_, _ = w.Write([]byte("first document"))
		}
	}))
	defer server.Close()

	var got []types.Provenance
	e := &URLEnumerator{
		URLs:   []string{server.URL + "/first.txt", server.URL + "/second.zip"},
		Config: Config{ExtractArchives: "all", ExtractLimits: DefaultExtractionLimits(), NumReaders: 1},
	}
	require.NoError(t, e.Enumerate(context.Background(), func(_ []byte, _ types.BlobID, p types.Provenance) error {
		got = append(got, p)
		return nil
	}))
	require.Equal(t, 2, requests)
	require.Equal(t, []types.Provenance{
		types.FileProvenance{FilePath: server.URL + "/first.txt"},
		types.ArchiveProvenance{ArchivePath: server.URL + "/second.zip", MemberPath: "inside.txt"},
	}, got)
	entries, err := os.ReadDir(tmp)
	require.NoError(t, err)
	require.Empty(t, entries)
}

func TestURLEnumerator_SizeLimitCleansUp(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("too large"))
	}))
	defer server.Close()
	e := &URLEnumerator{URLs: []string{server.URL + "/large.txt"}, Config: Config{MaxFileSize: 3}}
	err := e.Enumerate(context.Background(), func([]byte, types.BlobID, types.Provenance) error { return nil })
	require.ErrorContains(t, err, "--max-file-size")
	entries, err := os.ReadDir(tmp)
	require.NoError(t, err)
	require.Empty(t, entries)
}
