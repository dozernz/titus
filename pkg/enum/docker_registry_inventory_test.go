package enum

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/stretchr/testify/require"
)

func TestDockerTagInventoryParallel(t *testing.T) {
	const repositoryCount = dockerTagInventoryWorkers + 4
	started := make(chan struct{}, repositoryCount)
	release := make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var active, maximum atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/" {
			_, _ = fmt.Fprint(w, "{}")
			return
		}
		current := active.Add(1)
		defer active.Add(-1)
		for old := maximum.Load(); current > old; old = maximum.Load() {
			if maximum.CompareAndSwap(old, current) {
				break
			}
		}
		started <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		index := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v2/team/"), "/tags/list")
		_, _ = fmt.Fprintf(w, `{"tags":["tag-%s"]}`, index)
	}))
	defer server.Close()
	// Cancel requests before closing the server if a barrier assertion fails.
	defer cancel()
	host := server.Listener.Addr().String()
	plainHTTP := false
	registry, err := NewDockerRegistryEnumerator(host, false, &plainHTTP, Config{})
	require.NoError(t, err)
	var repositories []name.Repository
	for i := range repositoryCount {
		repo, err := name.NewRepository(host+"/team/"+strconv.Itoa(i), name.Insecure)
		require.NoError(t, err)
		repositories = append(repositories, repo)
	}
	var progress []string
	registry.ProgressFunc = func(format string, args ...any) {
		progress = append(progress, fmt.Sprintf(format, args...))
	}
	type result struct {
		tags [][]DockerTag
		err  error
	}
	done := make(chan result, 1)
	go func() {
		tags, err := registry.inventoryTags(ctx, repositories)
		done <- result{tags, err}
	}()
	// A full pool of requests must enter before any is allowed to finish. This
	// verifies concurrency without relying on elapsed-time comparisons.
	for range dockerTagInventoryWorkers {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("tag requests did not run concurrently")
		}
	}
	close(release)
	select {
	case got := <-done:
		require.NoError(t, got.err)
		require.Len(t, got.tags, repositoryCount)
		for i, tags := range got.tags {
			require.Equal(t, []DockerTag{{Name: "tag-" + strconv.Itoa(i)}}, tags)
		}
		require.Equal(t, int64(dockerTagInventoryWorkers), maximum.Load())
		require.Contains(t, progress, fmt.Sprintf("Listed tags for %d/%d repositories", repositoryCount, repositoryCount))
	case <-ctx.Done():
		t.Fatal("tag inventory did not finish")
	}
}

func TestDockerTagInventoryFailureCancelsRequests(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			_, _ = fmt.Fprint(w, "{}")
		case "/v2/team/fail/tags/list":
			http.NotFound(w, r)
		default:
			<-r.Context().Done()
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	host := server.Listener.Addr().String()
	plainHTTP := false
	registry, err := NewDockerRegistryEnumerator(host, false, &plainHTTP, Config{})
	require.NoError(t, err)
	var repositories []name.Repository
	for _, suffix := range []string{"fail", "waiting", "also-waiting"} {
		repo, err := name.NewRepository(host+"/team/"+suffix, name.Insecure)
		require.NoError(t, err)
		repositories = append(repositories, repo)
	}
	tags, err := registry.inventoryTags(ctx, repositories)
	require.ErrorContains(t, err, "listing tags for "+host+"/team/fail")
	require.Nil(t, tags)
	require.NoError(t, ctx.Err(), "failure should cancel sibling requests without waiting for the parent timeout")
}
