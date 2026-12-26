package main

import (
	"context"
	"errors"
	"runtime"
	"strconv"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestDockerImageWorkersDefault(t *testing.T) {
	flag := scanCmd.Flags().Lookup("docker-image-workers")
	require.NotNil(t, flag)
	require.Equal(t, "NumCPU", flag.DefValue)
	require.Equal(t, strconv.Itoa(runtime.NumCPU()), flag.Value.String())
}

func TestDockerImageLimitValidation(t *testing.T) {
	oldLimit, oldAll := scanDockerImageLimit, scanDockerScanAll
	t.Cleanup(func() { scanDockerImageLimit, scanDockerScanAll = oldLimit, oldAll })
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	scanDockerImageLimit, scanDockerScanAll = -1, true
	require.ErrorContains(t, runScan(cmd, []string{"registry.example.com"}), "--docker-image-limit must be non-negative")
	scanDockerImageLimit, scanDockerScanAll = 1, false
	require.ErrorContains(t, runScan(cmd, []string{"registry.example.com"}), "--docker-image-limit requires --docker-scan-all")
}

func TestDockerBlobOutcomes(t *testing.T) {
	for _, keep := range []bool{false, true} {
		t.Run(map[bool]string{false: "clean", true: "matching"}[keep], func(t *testing.T) {
			outcomes := newDockerBlobOutcomes()
			id := types.ComputeBlobID([]byte("content"))
			require.True(t, outcomes.claim(id))
			require.False(t, outcomes.claim(id))
			done := make(chan bool, 1)
			go func() { result, _ := outcomes.wait(t.Context(), id); done <- result }()
			outcomes.finish(id, keep, nil)
			require.Equal(t, keep, <-done)
			require.Empty(t, outcomes.pending, "completed blobs must release channels and in-flight records")
			require.False(t, outcomes.claim(id), "completed content must not be matched again")
			got, err := outcomes.wait(t.Context(), id)
			require.NoError(t, err)
			require.Equal(t, keep, got)
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	outcomes := newDockerBlobOutcomes()
	id := types.ComputeBlobID([]byte("pending"))
	require.True(t, outcomes.claim(id))
	cancel()
	_, err := outcomes.wait(ctx, id)
	require.ErrorIs(t, err, context.Canceled)
	failure := errors.New("matching failed")
	outcomes.finish(id, false, failure)
	_, err = outcomes.wait(t.Context(), id)
	require.ErrorIs(t, err, failure)
}
