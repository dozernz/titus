package enum

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestGitTreeEnumerator_MultipleRepositories(t *testing.T) {
	skipIfNoGit(t)
	root := t.TempDir()
	a := filepath.Join(root, "one")
	b := filepath.Join(root, "group", "two")
	c := filepath.Join(a, "nested")
	for _, repo := range []string{a, b, c} {
		require.NoError(t, os.MkdirAll(repo, 0755))
	}
	// Make A's commits before initializing the nested repository.
	for _, repo := range []string{a, b, c} {
		initGitRepo(t, repo)
		writeFile(t, filepath.Join(repo, "history.txt"), "historical "+filepath.Base(repo))
		writeFile(t, filepath.Join(repo, "shared.txt"), "identical committed content")
		runGit(t, repo, "add", "history.txt", "shared.txt")
		runGit(t, repo, "commit", "-m", "initial")
		runGit(t, repo, "rm", "history.txt")
		runGit(t, repo, "commit", "-m", "remove file")
		writeFile(t, filepath.Join(repo, "untracked.txt"), "working tree "+filepath.Base(repo))
		writeFile(t, filepath.Join(repo, ".git", "metadata.txt"), "metadata should not be scanned")
	}
	writeFile(t, filepath.Join(root, "outside.txt"), "ordinary file")
	writeFile(t, filepath.Join(root, "group", "outside.txt"), "another ordinary file")

	// A real .git file (linked worktree) must also be discovered.
	linked := filepath.Join(root, "linked")
	runGit(t, a, "worktree", "add", "--detach", linked)
	writeFile(t, filepath.Join(linked, "untracked.txt"), "linked working tree")

	var mu sync.Mutex
	seen := map[string][]types.Provenance{}
	e := NewGitTreeEnumerator(Config{Root: root, IgnoreFile: os.DevNull, NumReaders: 2})
	require.NoError(t, e.Enumerate(context.Background(), func(content []byte, _ types.BlobID, p types.Provenance) error {
		mu.Lock()
		defer mu.Unlock()
		seen[string(content)] = append(seen[string(content)], p)
		return nil
	}))
	require.Empty(t, seen["metadata should not be scanned"])
	for _, repo := range []string{a, b, c, linked} {
		content := "working tree " + filepath.Base(repo)
		if repo == linked {
			content = "linked working tree"
		}
		require.Len(t, seen[content], 1, content)
		p, ok := seen[content][0].(types.GitProvenance)
		require.True(t, ok)
		require.Equal(t, repo, p.RepoRoot)
		require.Equal(t, "untracked.txt", p.BlobPath)
		require.Nil(t, p.Commit)
	}
	require.Len(t, seen["identical committed content"], 4)
	for _, repo := range []string{a, b, c} {
		history := seen["historical "+filepath.Base(repo)]
		wantCount := 1
		if repo == a {
			wantCount = 2 // also reachable from the linked worktree
		}
		require.Len(t, history, wantCount)
		for _, p := range history {
			gp, ok := p.(types.GitProvenance)
			require.True(t, ok)
			require.NotNil(t, gp.Commit)
		}
	}
	for _, content := range []string{"ordinary file", "another ordinary file"} {
		require.Len(t, seen[content], 1)
		require.IsType(t, types.FileProvenance{}, seen[content][0])
	}
}

func TestGitTreeEnumerator_NoRepositories(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "file.txt"), "ordinary")
	var seen []types.Provenance
	require.NoError(t, NewGitTreeEnumerator(Config{Root: root, NumReaders: 1}).Enumerate(context.Background(), func(_ []byte, _ types.BlobID, p types.Provenance) error {
		seen = append(seen, p)
		return nil
	}))
	require.Equal(t, []types.Provenance{types.FileProvenance{FilePath: filepath.Join(root, "file.txt")}}, seen)
}

func TestGitTreeEnumerator_SubdirectoryOfRepository(t *testing.T) {
	skipIfNoGit(t)
	root := t.TempDir()
	initGitRepo(t, root)
	writeFile(t, filepath.Join(root, "history.txt"), "historical outside scan root")
	sub := filepath.Join(root, "sub")
	require.NoError(t, os.Mkdir(sub, 0755))
	writeFile(t, filepath.Join(sub, "file.txt"), "tracked within scan root")
	gitAddCommit(t, root, "initial")
	var mu sync.Mutex
	seen := map[string]types.Provenance{}
	require.NoError(t, NewGitTreeEnumerator(Config{Root: sub, NumReaders: 1}).Enumerate(context.Background(), func(content []byte, _ types.BlobID, p types.Provenance) error {
		mu.Lock()
		defer mu.Unlock()
		seen[string(content)] = p
		return nil
	}))
	for _, content := range []string{"historical outside scan root", "tracked within scan root"} {
		p, ok := seen[content].(types.GitProvenance)
		require.True(t, ok)
		require.Equal(t, sub, p.RepoRoot)
		require.Equal(t, root, p.RepoTop)
		require.NotNil(t, p.Commit)
	}
}

func TestGitTreeEnumerator_WithoutGitBinary(t *testing.T) {
	skipIfNoGit(t)
	root := t.TempDir()
	for _, name := range []string{"a", "b"} {
		repo := filepath.Join(root, name)
		require.NoError(t, os.Mkdir(repo, 0755))
		initGitRepo(t, repo)
		writeFile(t, filepath.Join(repo, "old.txt"), "past "+name)
		gitAddCommit(t, repo, "initial")
		runGit(t, repo, "rm", "old.txt")
		runGit(t, repo, "commit", "-m", "remove")
	}
	t.Setenv("PATH", t.TempDir())
	var mu sync.Mutex
	seen := map[string]types.Provenance{}
	require.NoError(t, NewGitTreeEnumerator(Config{Root: root, NumReaders: 1}).Enumerate(context.Background(), func(content []byte, _ types.BlobID, p types.Provenance) error {
		mu.Lock()
		defer mu.Unlock()
		seen[string(content)] = p
		return nil
	}))
	for _, name := range []string{"a", "b"} {
		p, ok := seen["past "+name].(types.GitProvenance)
		require.True(t, ok)
		require.Equal(t, filepath.Join(root, name), p.RepoRoot)
		require.NotNil(t, p.Commit)
	}
}
