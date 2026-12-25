package serve

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/titus/pkg/datastore"
	"github.com/praetorian-inc/titus/pkg/enum"
	"github.com/praetorian-inc/titus/pkg/scanner"
	"github.com/praetorian-inc/titus/pkg/types"
)

// recordingServer is a v2 server that records to a datastore at dir.
func recordingServer(t *testing.T, dir string) (*v2Server, *datastore.Datastore) {
	t.Helper()
	return recordingServerWith(t, dir, false)
}

// recordingServerWith is recordingServer, with SetAllBlobs(allBlobs).
func recordingServerWith(t *testing.T, dir string, allBlobs bool) (*v2Server, *datastore.Datastore) {
	t.Helper()
	ds, err := datastore.Open(dir, datastore.Options{})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ds.Close() })
	rules, err := scanner.GetBuiltinRules()
	require.NoError(t, err)
	rec, err := NewRecorder(ds.Store, nil, rules, nil, func(f string, a ...any) { t.Logf(f, a...) })
	require.NoError(t, err)
	rec.SetAllBlobs(allBlobs)
	return startV2Server(t, Options{Workers: 4, Recorder: rec, PathConfig: enum.Config{
		ExtractArchives: "all", IgnoreFile: "/dev/null", MaxFileSize: 10 << 20, ExtractLimits: enum.DefaultExtractionLimits(),
	}}), ds
}

func extendedPayloads(t *testing.T, ds *datastore.Datastore, id types.BlobID) []map[string]any {
	t.Helper()
	provs, err := ds.Store.GetAllProvenance(id)
	require.NoError(t, err)
	var out []map[string]any
	for _, p := range provs {
		if e, ok := p.(types.ExtendedProvenance); ok {
			out = append(out, e.Payload)
		}
	}
	return out
}

// Every request type records its blobs with matches and provenance; a
// scan_path adds the client's provenance next to the archive member's, and a
// rescan of the same content adds the new provenance.
func TestRecorder_RecordsAllRequestTypes(t *testing.T) {
	dir := t.TempDir()
	s, ds := recordingServer(t, filepath.Join(dir, "titus.ds"))

	archive := filepath.Join(dir, "drop.tar.gz")
	secret := []byte("token = " + fakeGitHubToken + "\n")
	require.NoError(t, os.WriteFile(archive, writeTarGz(t, "app/.env", secret), 0o600))

	s.send(t, `{"type":"scan_path","id":"p1","payload":{"path":`+quote(archive)+`,"provenance":{"source":"upload","path":"batch 1 / bundle.tar.gz","url":"https://files.example/batch/1"}}}`)
	resp := s.next(t)
	require.True(t, resp.Success, resp.Error)
	// The same content again, under other provenance given at the request level.
	s.send(t, `{"type":"scan","id":"c1","provenance":{"source":"upload","path":"batch 2 / notes.txt"},"payload":{"content":`+quote(string(secret))+`}}`)
	require.True(t, s.next(t).Success)
	// A clean blob is not recorded by default.
	s.send(t, `{"type":"scan_batch","id":"b1","payload":{"items":[{"source":"clean.txt","content":"nothing"}]}}`)
	require.True(t, s.next(t).Success)
	s.send(t, `{"type":"close"}`)
	s.wait(t)

	id := types.ComputeBlobID(secret)
	matches, err := ds.Store.GetMatches(id)
	require.NoError(t, err)
	require.NotEmpty(t, matches)
	findings, err := ds.Store.GetFindings()
	require.NoError(t, err)
	assert.NotEmpty(t, findings)

	payloads := extendedPayloads(t, ds, id)
	require.Len(t, payloads, 2)
	var paths []string
	for _, p := range payloads {
		paths = append(paths, fmt.Sprint(p["path"]))
	}
	assert.ElementsMatch(t, []string{"batch 1 / bundle.tar.gz", "batch 2 / notes.txt"}, paths)

	provs, err := ds.Store.GetAllProvenance(id)
	require.NoError(t, err)
	var sawArchive bool
	for _, p := range provs {
		if a, ok := p.(types.ArchiveProvenance); ok {
			sawArchive = true
			assert.Equal(t, "app/.env", a.MemberPath)
		}
	}
	assert.True(t, sawArchive, "the archive member provenance is kept: %v", provs)

	occs, err := ds.Store.GetOccurrences(id)
	require.NoError(t, err)
	var sources []string
	for _, o := range occs {
		sources = append(sources, o.Source)
	}
	assert.Contains(t, sources, "upload")

	clean := types.ComputeBlobID([]byte("nothing"))
	exists, err := ds.Store.BlobExists(clean)
	require.NoError(t, err)
	assert.False(t, exists)
}

// With SetAllBlobs(true) clean blobs are recorded with their provenance, as
// titus scan does.
func TestRecorder_AllBlobs(t *testing.T) {
	dir := t.TempDir()
	s, ds := recordingServerWith(t, filepath.Join(dir, "titus.ds"), true)
	s.send(t, `{"type":"scan","id":"c1","provenance":{"source":"upload","path":"clean.txt"},"payload":{"content":"nothing"}}`)
	require.True(t, s.next(t).Success)
	s.send(t, `{"type":"close"}`)
	s.wait(t)
	clean := types.ComputeBlobID([]byte("nothing"))
	exists, err := ds.Store.BlobExists(clean)
	require.NoError(t, err)
	assert.True(t, exists)
	assert.Len(t, extendedPayloads(t, ds, clean), 1)
}

// Parallel requests write to one datastore without losing blobs (run with -race).
func TestRecorder_ParallelRequests(t *testing.T) {
	dir := t.TempDir()
	s, ds := recordingServer(t, filepath.Join(dir, "titus.ds"))

	const n = 40
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range n {
			content := fmt.Sprintf("file %d token = %s\n", i, fakeGitHubToken)
			if i%2 == 1 {
				content = fmt.Sprintf("clean file %d", i)
			}
			s.send(t, `{"type":"scan","id":"r`+fmt.Sprint(i)+`","provenance":{"source":"test","path":"p`+fmt.Sprint(i)+`"},"payload":{"content":`+quote(content)+`}}`)
		}
	}()
	for range n {
		require.True(t, s.next(t).Success)
	}
	wg.Wait()
	s.send(t, `{"type":"close"}`)
	s.wait(t)

	for i := range n {
		content := fmt.Sprintf("file %d token = %s\n", i, fakeGitHubToken)
		if i%2 == 1 {
			content = fmt.Sprintf("clean file %d", i)
		}
		ok, err := ds.Store.BlobExists(types.ComputeBlobID([]byte(content)))
		require.NoError(t, err)
		assert.Equal(t, i%2 == 0, ok, "blob %d: only blobs with matches are recorded", i)
	}
	all, err := ds.Store.GetAllMatches()
	require.NoError(t, err)
	assert.Len(t, all, n/2)
}

func TestRecorder_StoreBlobsAndNoRecorder(t *testing.T) {
	dir := t.TempDir()
	ds, err := datastore.Open(filepath.Join(dir, "ds"), datastore.Options{StoreBlobs: true})
	require.NoError(t, err)
	defer ds.Close()
	rec, err := NewRecorder(ds.Store, ds.BlobStore, nil, nil, func(string, ...any) {})
	require.NoError(t, err)
	rec.StoreBlob([]byte("hello"), true)
	assert.True(t, ds.BlobStore.Exists(types.ComputeBlobID([]byte("hello"))))

	// Without a recorder a request with provenance still works.
	core, err := scanner.NewCore("builtin", nil)
	require.NoError(t, err)
	defer core.Close()
	out := &strings.Builder{}
	srv := NewServer(core, strings.NewReader(`{"type":"scan","provenance":{"a":"b"},"payload":{"content":"x"}}`+"\n"), out)
	require.NoError(t, srv.Run(context.Background()))
	assert.Contains(t, out.String(), `"success":true`)
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
