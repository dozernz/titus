package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDockerProgressConsolidatesCounters(t *testing.T) {
	oldQuiet, oldVerbose := quiet, verbose
	t.Cleanup(func() { quiet, verbose = oldQuiet, oldVerbose })
	quiet, verbose = false, false
	var out bytes.Buffer
	now := time.Unix(100, 0)
	progress := dockerProgressFuncWithClock(&out, func() time.Time { return now })
	progress("%d/%d images processed", 0, 10000)
	for i := 1; i < 10000; i++ {
		progress("Finished reading image %s", "image:tag")
		progress("Tag %d/%d %s: fetching image metadata", i, 10000, "image:tag")
		progress("%d/%d images processed", i, 10000)
	}
	now = now.Add(2 * time.Second)
	progress("%d/%d images processed", 9999, 10000)
	progress("%d/%d images processed", 10000, 10000)
	progress("%d/%d images processed", 10000, 10000)
	require.Equal(t, "[docker] 0/10000 images processed\n[docker] 9999/10000 images processed\n[docker] 10000/10000 images processed\n", out.String())
	progress("Layer %s: Retrying interrupted blob stream", "sha256:abc")
	require.Contains(t, out.String(), "Retrying interrupted blob stream")
	require.NotContains(t, strings.ToLower(out.String()), "finished reading")
}
