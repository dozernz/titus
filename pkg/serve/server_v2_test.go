package serve

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/titus/pkg/enum"
	"github.com/praetorian-inc/titus/pkg/scanner"
)

// fakeGitHubToken is split so the literal never appears in the source.
var fakeGitHubToken = "ghp" + "_rMxI4D19yXxH9sMmDQwfoM952tRBZhT5bTLi"

// v2Server runs a server on pipes. send writes one request line, next reads
// one response, done receives Run's result.
type v2Server struct {
	in   *io.PipeWriter
	out  *bufio.Scanner
	done chan error
}

func startV2Server(t *testing.T, opts Options) *v2Server {
	t.Helper()
	core, err := scanner.NewCore("builtin", nil)
	require.NoError(t, err)
	t.Cleanup(core.Close)

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	srv := NewServer(core, inR, outW)
	srv.SetOptions(opts)
	s := &v2Server{in: inW, out: bufio.NewScanner(outR), done: make(chan error, 1)}
	s.out.Buffer(make([]byte, 1<<20), 16<<20)
	go func() {
		err := srv.Run(context.Background())
		_ = outW.Close()
		s.done <- err
	}()
	t.Cleanup(func() { _ = inW.Close(); _ = outR.Close() })
	require.Equal(t, "ready", s.next(t).Type)
	return s
}

func (s *v2Server) send(t *testing.T, req string) {
	t.Helper()
	_, err := io.WriteString(s.in, req+"\n")
	require.NoError(t, err)
}

func (s *v2Server) next(t *testing.T) Response {
	t.Helper()
	require.True(t, s.out.Scan(), "no response: %v", s.out.Err())
	var resp Response
	require.NoError(t, json.Unmarshal(s.out.Bytes(), &resp), s.out.Text())
	return resp
}

func (s *v2Server) wait(t *testing.T) {
	t.Helper()
	select {
	case err := <-s.done:
		require.NoError(t, err)
	case <-time.After(30 * time.Second):
		t.Fatal("server did not exit")
	}
}

// holdResponse delays the v2 response to the request with id until the
// returned function is called.
func holdResponse(t *testing.T, id string) (release func()) {
	t.Helper()
	ch := make(chan struct{})
	beforeRespondV2 = func(req Request) {
		if req.ID == id {
			<-ch
		}
	}
	t.Cleanup(func() { beforeRespondV2 = nil })
	return func() { close(ch) }
}

func scanReq(id, content string) string {
	req, _ := json.Marshal(map[string]any{"type": "scan", "id": id, "payload": map[string]string{"content": content, "source": id}})
	return string(req)
}

func scanPathReq(id, path string, git bool) string {
	req, _ := json.Marshal(map[string]any{"type": "scan_path", "id": id, "payload": map[string]any{"path": path, "source": "src-" + id, "git": git}})
	return string(req)
}

// Requests with an id run concurrently and complete out of order, each
// response carrying its id; a v1 request (no id) still gets a v1 response.
func TestServerV2_ConcurrentRequestsKeepIDs(t *testing.T) {
	release := holdResponse(t, "slow")
	s := startV2Server(t, Options{Workers: 4})

	s.send(t, scanReq("slow", "token "+fakeGitHubToken))
	s.send(t, scanReq("fast", "nothing here"))
	s.send(t, `{"type":"scan","payload":{"content":"token `+fakeGitHubToken+`","source":"v1"}}`)

	got := map[string]Response{}
	raw := map[string]string{}
	for range 2 {
		resp := s.next(t)
		got[resp.ID] = resp
		raw[resp.ID] = s.out.Text()
	}
	require.Contains(t, got, "fast")
	require.Contains(t, got, "", "v1 response has no id")
	assert.Equal(t, "scan", got[""].Type)
	assert.NotContains(t, raw[""], `"id"`)

	release()
	slow := s.next(t)
	assert.Equal(t, "slow", slow.ID)
	assert.True(t, slow.Success)
	var data scanner.ScanResult
	require.NoError(t, json.Unmarshal(slow.Data, &data))
	require.Len(t, data.Matches, 1)
	assert.Equal(t, "np.github.1", data.Matches[0].RuleID)

	s.send(t, `{"type":"close"}`)
	s.wait(t)
}

// close waits for the requests in flight before the server exits.
func TestServerV2_CloseDrains(t *testing.T) {
	release := holdResponse(t, "slow")
	s := startV2Server(t, Options{Workers: 2})

	s.send(t, scanReq("slow", "token "+fakeGitHubToken))
	s.send(t, `{"type":"close"}`)
	select {
	case <-s.done:
		t.Fatal("server exited with a request in flight")
	case <-time.After(200 * time.Millisecond):
	}
	release()
	resp := s.next(t)
	assert.Equal(t, "slow", resp.ID)
	assert.True(t, resp.Success)
	s.wait(t)
}

func writeTarGz(t *testing.T, name string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(content))}))
	_, err := tw.Write(content)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

func writeZip(t *testing.T, name string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(name)
	require.NoError(t, err)
	_, err = w.Write(content)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func matchPaths(t *testing.T, resp Response) (ScanPathData, []string) {
	t.Helper()
	require.True(t, resp.Success, resp.Error)
	var data struct {
		ScanPathData
		Matches []struct {
			RuleID    string
			Locations []PathLocation `json:"locations"`
		} `json:"matches"`
	}
	require.NoError(t, json.Unmarshal(resp.Data, &data))
	var paths []string
	for _, m := range data.Matches {
		assert.Equal(t, "np.github.1", m.RuleID)
		for _, l := range m.Locations {
			paths = append(paths, l.Path)
		}
	}
	return data.ScanPathData, paths
}

// scan_path reports the path of a secret inside a tar.gz inside a zip, and
// recognises extensionless zip and gzip files by their magic bytes.
func TestServerV2_ScanPathNestedArchives(t *testing.T) {
	dir := t.TempDir()
	env := []byte("GITHUB_TOKEN=" + fakeGitHubToken + "\n")
	pkg := writeZip(t, "inner/a.tar.gz", writeTarGz(t, "etc/app.env", env))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pkg.zip"), pkg, 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "drop"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "drop", "artifact"), writeZip(t, "cfg.txt", []byte("t="+fakeGitHubToken)), 0o600))
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	_, _ = gw.Write([]byte("token: " + fakeGitHubToken))
	require.NoError(t, gw.Close())
	require.NoError(t, os.WriteFile(filepath.Join(dir, "drop", "log"), gz.Bytes(), 0o600))

	s := startV2Server(t, Options{Workers: 2, PathConfig: enum.Config{
		ExtractArchives: "all", IgnoreFile: "/dev/null", MaxFileSize: 10 << 20, ExtractLimits: enum.DefaultExtractionLimits(),
	}})
	s.send(t, scanPathReq("p1", dir, false))
	resp := s.next(t)
	assert.Equal(t, "p1", resp.ID)
	assert.Equal(t, "scan_path", resp.Type)
	data, paths := matchPaths(t, resp)
	assert.Equal(t, "src-p1", data.Source)
	assert.Equal(t, int64(3), data.FilesScanned)
	assert.Positive(t, data.BytesScanned)
	assert.ElementsMatch(t, []string{"drop/artifact!cfg.txt", "drop/log!content", "pkg.zip!inner/a.tar.gz!etc/app.env"}, paths)

	// Paths must be absolute local paths.
	s.send(t, scanPathReq("rel", "relative/dir", false))
	s.send(t, scanPathReq("url", "https://example.com/x", false))
	for range 2 {
		resp := s.next(t)
		assert.False(t, resp.Success)
		assert.Contains(t, []string{"rel", "url"}, resp.ID)
		assert.NotEmpty(t, resp.Error)
	}
	s.send(t, `{"type":"close"}`)
	s.wait(t)
}

// git:true scans the full history of a local repository: a secret deleted
// in a later commit is still found, with the commit that holds it.
func TestServerV2_ScanPathGitHistory(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	require.NoError(t, os.WriteFile(filepath.Join(repo, "deploy.sh"), []byte("export GH="+fakeGitHubToken+"\n"), 0o600))
	git("add", ".")
	git("commit", "-q", "-m", "add")
	old := git("rev-parse", "HEAD")
	git("rm", "-q", "deploy.sh")
	git("commit", "-q", "-m", "remove")

	s := startV2Server(t, Options{Workers: 2})
	s.send(t, scanPathReq("g1", repo, true))
	resp := s.next(t)
	require.True(t, resp.Success, resp.Error)
	var data struct {
		Matches []struct {
			Locations []PathLocation `json:"locations"`
		} `json:"matches"`
	}
	require.NoError(t, json.Unmarshal(resp.Data, &data))
	require.Len(t, data.Matches, 1)
	require.Len(t, data.Matches[0].Locations, 1)
	loc := data.Matches[0].Locations[0]
	assert.Equal(t, "deploy.sh", loc.Path)
	require.NotNil(t, loc.Commit)
	assert.Equal(t, old, *loc.Commit)
	assert.NotNil(t, loc.CommitDate)

	// scan_git with an id streams its results; every message carries the id.
	s.send(t, `{"type":"scan_git","id":"sg","payload":{"path":"`+repo+`","walk_all":true}}`)
	for {
		resp := s.next(t)
		require.Equal(t, "sg", resp.ID)
		require.True(t, resp.Success, resp.Error)
		if resp.Type == "scan_git_done" {
			break
		}
		assert.Equal(t, "scan_git_result", resp.Type)
	}

	s.send(t, `{"type":"close"}`)
	s.wait(t)
}

// Concurrent scan_path requests share one matching pool; content already
// matched in this process is not matched again, but every location is still
// reported. Run with -race.
func TestServerV2_SharedPoolDedup(t *testing.T) {
	dir := t.TempDir()
	secret := []byte("GITHUB_TOKEN=" + fakeGitHubToken + "\n")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.env"), secret, 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "copy"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "copy", "a.env"), secret, 0o600))
	for i := range 20 {
		name := filepath.Join(dir, "clean"+strings.Repeat("x", i)+".txt")
		require.NoError(t, os.WriteFile(name, []byte(strings.Repeat("nothing ", i+1)), 0o600))
	}
	const files, unique, requests = 22, 21, 4

	s := startV2Server(t, Options{Workers: 3, PathConfig: enum.Config{IgnoreFile: "/dev/null", ExtractLimits: enum.DefaultExtractionLimits()}})
	// Write from another goroutine: with every worker busy the server stops
	// reading requests until its responses are read.
	go func() {
		for i := range requests {
			_, _ = io.WriteString(s.in, scanPathReq(string(rune('a'+i)), dir, false)+"\n")
			_, _ = io.WriteString(s.in, scanReq(string(rune('A'+i)), "token "+fakeGitHubToken)+"\n")
		}
	}()
	var deduped int64
	seen := map[string]bool{}
	for range 2 * requests {
		resp := s.next(t)
		require.True(t, resp.Success, resp.Error)
		require.False(t, seen[resp.ID], "duplicate response for %s", resp.ID)
		seen[resp.ID] = true
		if resp.Type != "scan_path" {
			continue
		}
		data, paths := matchPaths(t, resp)
		assert.Equal(t, int64(files), data.FilesScanned)
		assert.Equal(t, []string{"a.env", "copy/a.env"}, paths)
		deduped += data.BlobsDeduped
	}
	assert.Equal(t, int64(requests*files-unique), deduped)
	s.send(t, `{"type":"close"}`)
	s.wait(t)
}
