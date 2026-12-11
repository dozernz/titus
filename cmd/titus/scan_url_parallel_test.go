package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --url-file downloads up to --url-workers URLs at once, and the output is
// the same as with sequential downloads. TestMain sets TITUS_ONLINE=1.
func TestScan_URLFileParallel(t *testing.T) {
	token := "ghp" + "_rMxI4D19yXxH9sMmDQwfoM952tRBZhT5bTLi"
	const n = 3
	var (
		mu       sync.Mutex
		inflight int
		peak     int
		barrier  = n
		arrived  = make(chan struct{})
		opened   bool
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		inflight++
		peak = max(peak, inflight)
		if inflight == barrier && !opened {
			close(arrived)
			opened = true
		}
		hold := barrier > 1
		mu.Unlock()
		// Hold each download until all n are in flight (or give up).
		if hold {
			select {
			case <-arrived:
			case <-time.After(3 * time.Second):
			}
		}
		mu.Lock()
		inflight--
		mu.Unlock()
		_, _ = fmt.Fprintf(w, "file %s\nGITHUB_TOKEN=%s\n", r.URL.Path, token)
	}))
	defer server.Close()

	var urls []string
	for i := range n {
		urls = append(urls, fmt.Sprintf("%s/%d.env", server.URL, i))
	}
	list := filepath.Join(t.TempDir(), "urls.txt")
	require.NoError(t, os.WriteFile(list, []byte(strings.Join(urls, "\n")+"\n"), 0o600))

	oldFiles, oldWorkers, oldOutput, oldFormat := scanURLFiles, scanURLWorkers, scanOutputPath, scanOutputFormat
	t.Cleanup(func() {
		scanURLFiles, scanURLWorkers, scanOutputPath, scanOutputFormat = oldFiles, oldWorkers, oldOutput, oldFormat
		for _, name := range []string{"url-file", "url-workers", "output", "format"} {
			scanCmd.Flags().Lookup(name).Changed = false
		}
	})
	run := func(workers int) string {
		t.Helper()
		scanURLFiles = nil
		out, err := runRoot(t, "scan", "--url-file", list, "--url-workers", fmt.Sprint(workers), "--format", "json", "--output", ":memory:", "-q")
		require.NoError(t, err, out)
		return out
	}

	parallel := run(n)
	mu.Lock()
	assert.Equal(t, n, peak, "downloads did not overlap")
	peak, barrier = 0, 0
	mu.Unlock()
	for _, u := range urls {
		assert.Contains(t, parallel, u)
	}

	sequential := run(1)
	assert.Equal(t, 1, peak)
	// The same matches, apart from order (the scan workers already store
	// matches in completion order) and the throughput in the stats line.
	matches := func(out string) []string {
		_, rest, _ := strings.Cut(out, "\n")
		var raw []json.RawMessage
		require.NoError(t, json.Unmarshal([]byte(rest), &raw))
		got := make([]string, 0, len(raw))
		for _, m := range raw {
			got = append(got, string(m))
		}
		sort.Strings(got)
		return got
	}
	assert.Equal(t, matches(sequential), matches(parallel))
}
