package main

import (
	"testing"

	"github.com/praetorian-inc/titus/pkg/store"
	"github.com/stretchr/testify/require"
)

func TestDockerLayerCompletionWaitsForCommits(t *testing.T) {
	s := store.NewMemory()
	p := newDockerLayerProgress(s)
	hooks := p.hooks(true)
	const digest = "sha256:layer-fixture"
	skip, err := hooks.Skip(t.Context(), digest)
	require.NoError(t, err)
	require.False(t, skip)
	first, second := p.submitted.Add(1), p.submitted.Add(1)
	require.NoError(t, hooks.Complete(t.Context(), digest))
	// EOF alone, and out-of-order commits, must leave the marker incomplete.
	for _, committed := range [][]uint64{nil, {second}} {
		require.NoError(t, p.complete(committed, nil))
		done, err := s.DockerLayerScanned(digest)
		require.NoError(t, err)
		require.False(t, done)
	}
	require.NoError(t, p.complete([]uint64{first}, nil))
	skip, err = hooks.Skip(t.Context(), digest)
	require.NoError(t, err)
	require.True(t, skip)
	skip, err = p.hooks(false).Skip(t.Context(), digest)
	require.NoError(t, err)
	require.False(t, skip, "without --incremental layers are scanned again")
}

func TestDockerLayerCompletionWaitsForRetries(t *testing.T) {
	s := store.NewMemory()
	p := newDockerLayerProgress(s)
	hooks := p.hooks(true)
	const digest = "sha256:retry-fixture"
	_, err := hooks.Skip(t.Context(), digest)
	require.NoError(t, err)
	job := p.submitted.Add(1)
	require.NoError(t, hooks.Complete(t.Context(), digest))
	require.NoError(t, p.complete(nil, []uint64{job}))
	done, err := s.DockerLayerScanned(digest)
	require.NoError(t, err)
	require.False(t, done)
	require.NoError(t, p.completeRetries())
	done, err = s.DockerLayerScanned(digest)
	require.NoError(t, err)
	require.True(t, done)
}
