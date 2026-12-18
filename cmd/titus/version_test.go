package main

import (
	"bytes"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunVersion(t *testing.T) {
	// Create a buffer to capture output
	var buf bytes.Buffer

	// Create a test command with our buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&buf)

	// Execute version command
	err := runVersion(cmd, []string{})
	require.NoError(t, err)

	// Verify output contains version info
	output := buf.String()
	assert.Contains(t, output, "Titus")
	assert.Contains(t, output, version)
}

func TestVersionString_Commit(t *testing.T) {
	oldV, oldC := version, commit
	t.Cleanup(func() { version, commit = oldV, oldC })
	version, commit = "v9.9.9", "0123456789abcdef"
	assert.Contains(t, versionString(), "v9.9.9 (commit 0123456")
	commit = "0123456-dirty"
	assert.Contains(t, versionString(), "(commit 0123456, dirty)")
}

func TestRootVersionFlag(t *testing.T) {
	assert.NotEmpty(t, rootCmd.Version)
}
