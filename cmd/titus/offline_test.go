package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/titus/pkg/netpolicy"
)

// offlineCLI clears TITUS_ONLINE (TestMain sets it) and restores every flag
// variable these tests touch, since cobra never resets them.
func offlineCLI(t *testing.T) {
	t.Helper()
	t.Setenv(netpolicy.EnvVar, "")
	oldOnline, oldQuiet := online, quiet
	oldValidate, oldScope, oldGit := scanValidate, scanScopeEnabled, scanGit
	oldOutput, oldFormat, oldDocker := scanOutputPath, scanOutputFormat, scanDocker
	oldToken := analyzeToken
	t.Cleanup(func() {
		online, quiet = oldOnline, oldQuiet
		scanValidate, scanScopeEnabled, scanGit = oldValidate, oldScope, oldGit
		scanOutputPath, scanOutputFormat, scanDocker = oldOutput, oldFormat, oldDocker
		analyzeToken = oldToken
		netpolicy.SetOnline(false)
		for _, name := range []string{"online", "validate", "score-scope", "git", "docker"} {
			if f := rootCmd.PersistentFlags().Lookup(name); f != nil {
				f.Changed = false
			}
			if f := scanCmd.Flags().Lookup(name); f != nil {
				f.Changed = false
			}
		}
	})
}

func TestOffline_ScanValidateNeedsOptIn(t *testing.T) {
	offlineCLI(t)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.txt"), []byte("nothing here\n"), 0o600))

	out, err := runRoot(t, "scan", dir, "--validate", "--format", "json", "--output", ":memory:", "-q")
	require.Error(t, err)
	assert.True(t, errors.Is(err, netpolicy.ErrDisabled), "err = %v", err)
	assert.Contains(t, out, "network access is disabled: pass --online or set TITUS_ONLINE=1 to use --validate")

	_, err = runRoot(t, "scan", dir, "--validate", "--online", "--format", "json", "--output", ":memory:", "-q")
	require.NoError(t, err)

	online, scanValidate = false, false
	t.Setenv(netpolicy.EnvVar, "1")
	_, err = runRoot(t, "scan", dir, "--validate", "--format", "json", "--output", ":memory:", "-q")
	require.NoError(t, err)
}

func TestOffline_RemoteTargetsRejected(t *testing.T) {
	cases := [][]string{
		{"scan", "github.com/octokit/octokit.js", "--output", ":memory:", "-q"},
		{"scan", "https://gitlab.com/group/project", "--output", ":memory:", "-q"},
		{"scan", "docker://alpine:latest", "--output", ":memory:", "-q"},
		{"scan", "s3://bucket/prefix", "--output", ":memory:", "-q"},
		{"scan", "--url", "https://example.com/a.txt", "--output", ":memory:", "-q"},
		{"enum", "github", "octokit/octokit.js", "-q"},
		{"analyze", "--token", "AKIAIOSFODNN7EXAMPLE", "-q"},
	}
	for _, args := range cases {
		t.Run(strings.Join(args[:2], " "), func(t *testing.T) {
			offlineCLI(t)
			scanURLs = nil
			t.Cleanup(func() { scanURLs = nil })
			_, err := runRoot(t, args...)
			require.Error(t, err)
			assert.True(t, errors.Is(err, netpolicy.ErrDisabled), "err = %v", err)
		})
	}
}

func TestOffline_LocalScansStillWork(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	offlineCLI(t)
	repo := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
	}
	run("init", "-q")
	// An unreachable remote: a scan must never contact it.
	run("remote", "add", "origin", "https://192.0.2.1/example/repo.git")
	require.NoError(t, os.WriteFile(filepath.Join(repo, "config.txt"), []byte("aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"), 0o600))
	run("add", ".")
	run("commit", "-q", "-m", "init")

	out, err := runRoot(t, "scan", repo, "--format", "json", "--output", ":memory:", "-q")
	require.NoError(t, err, out)
	out, err = runRoot(t, "scan", "--git", repo, "--format", "json", "--output", ":memory:", "-q")
	require.NoError(t, err, out)
	assert.False(t, netpolicy.Online())
}
