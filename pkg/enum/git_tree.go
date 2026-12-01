package enum

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/praetorian-inc/titus/pkg/types"
)

// GitTreeEnumerator scans local Git repositories beneath a directory, as
// well as ordinary files outside those repositories. Each repository's
// working tree is merged with its history independently.
type GitTreeEnumerator struct {
	config Config
}

func NewGitTreeEnumerator(config Config) *GitTreeEnumerator {
	return &GitTreeEnumerator{config: config}
}

func (e *GitTreeEnumerator) Enumerate(ctx context.Context, callback blobCallback) error {
	root := filepath.Clean(e.config.Root)
	roots := make(map[string]bool)
	var repos []string

	add := func(path string) {
		if !roots[path] {
			roots[path] = true
			repos = append(repos, path)
		}
	}

	// Do not descend into Git metadata or follow directory symlinks.
	// A .git file also identifies a linked worktree or submodule.
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err != nil {
			if path == root {
				return err
			}
			fmt.Fprintf(os.Stderr, "warning: %s\n", types.SanitizeDisplay(err.Error()))
			return nil
		}
		if path != root && d.Name() == ".git" {
			if d.IsDir() || d.Type().IsRegular() {
				add(filepath.Dir(path))
			}
			if d.IsDir() {
				return filepath.SkipDir
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	// Preserve scans started inside an existing repository or at a bare
	// repository's root, using the same hardened, local-only Git commands.
	if !roots[root] {
		if info, err := os.Stat(root); err == nil && info.IsDir() {
			if !gitBinaryAvailable() {
				if _, err := openGoGitRepo(root); err == nil {
					add(root)
				}
			} else {
				out, err := hardenedGit(ctx, root, "rev-parse", "--is-inside-work-tree", "--is-bare-repository").Output()
				if err == nil {
					for _, line := range strings.Fields(string(out)) {
						if line == "true" {
							add(root)
							break
						}
					}
				}
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	scan := func(path string, history bool) error {
		config := e.config
		config.Root = path
		if path == root {
			config.Root = e.config.Root // preserve the original root spelling
		}
		files := NewFilesystemEnumerator(config)
		files.gitRoots = roots
		if !history {
			return files.Enumerate(ctx, callback)
		}
		git := NewGitEnumerator(config)
		git.WalkAll = true
		return NewCombinedEnumerator(git, files).Enumerate(ctx, callback)
	}

	// Files outside detected repositories retain normal file provenance.
	if !roots[root] {
		if err := scan(root, false); err != nil {
			return err
		}
	}
	// Do not deduplicate across repositories here: identical content can
	// have distinct history and working-tree locations in each of them.
	for _, repo := range repos {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := scan(repo, true); err != nil {
			return fmt.Errorf("scanning git repository %s: %w", types.SanitizeDisplay(repo), err)
		}
	}
	return ctx.Err()
}
