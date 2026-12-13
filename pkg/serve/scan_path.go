package serve

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/praetorian-inc/titus/pkg/enum"
	"github.com/praetorian-inc/titus/pkg/types"
)

// pathBlob collects the locations and matches of one unique blob.
type pathBlob struct {
	locations []PathLocation
	matches   []*types.Match
}

// scanPathV2 scans a local file or directory (or, with git, a local
// repository's full history) like "titus scan" does, with the server's
// options, and returns every match with all of its locations. Blobs whose
// content was already matched in this process are not matched again.
func (s *Server) scanPathV2(ctx context.Context, payload json.RawMessage) (*ScanPathData, error) {
	var p ScanPathPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil, err
	}
	if p.Path == "" {
		return nil, errors.New("path is required")
	}
	if strings.Contains(p.Path, "://") {
		return nil, errors.New("path must be a local absolute path, not a URL")
	}
	if !filepath.IsAbs(p.Path) {
		return nil, fmt.Errorf("path must be absolute: %s", types.SanitizeDisplay(p.Path))
	}
	info, err := os.Stat(p.Path)
	if err != nil {
		return nil, fmt.Errorf("path does not exist: %s", types.SanitizeDisplay(p.Path))
	}
	root := filepath.Clean(p.Path)

	config := s.requestConfig(root, p)
	var enumerator enum.Enumerator
	if p.Git {
		if !info.IsDir() {
			return nil, errors.New(`"git":true needs a repository directory`)
		}
		// Local history only: titus's git commands never fetch.
		enumerator = enum.NewGitTreeEnumerator(config)
	} else {
		enumerator = enum.NewFilesystemEnumerator(config)
	}

	source := p.Source
	if source == "" {
		source = p.Path
	}

	var (
		mu    sync.Mutex
		blobs = make(map[types.BlobID]*pathBlob)
	)
	stats, err := s.enumerateAndMatch(ctx, enumerator, p.Provenance, func(prov types.Provenance, matches []*types.Match) error {
		locations := pathLocations(root, info.IsDir(), prov)
		mu.Lock()
		defer mu.Unlock()
		blobID := matches[0].BlobID
		blob, ok := blobs[blobID]
		if !ok {
			blob = &pathBlob{matches: matches}
			blobs[blobID] = blob
		}
		blob.locations = append(blob.locations, locations...)
		return nil
	})
	if err != nil {
		return nil, err
	}

	data := &ScanPathData{
		Source:       source,
		FilesScanned: stats.blobs.Load(),
		BytesScanned: stats.bytes.Load(),
		BlobsDeduped: stats.deduped.Load(),
		Matches:      []PathMatch{},
	}
	for _, blob := range blobs {
		locations := sortLocations(blob.locations)
		for _, m := range blob.matches {
			data.Matches = append(data.Matches, PathMatch{Match: m, Locations: locations})
		}
	}
	slices.SortFunc(data.Matches, func(a, b PathMatch) int {
		return cmp.Or(
			cmp.Compare(firstPath(a), firstPath(b)),
			cmp.Compare(a.Location.Offset.Start, b.Location.Offset.Start),
			cmp.Compare(a.RuleID, b.RuleID),
		)
	})
	return data, nil
}

func firstPath(m PathMatch) string {
	if len(m.Locations) == 0 {
		return ""
	}
	return m.Locations[0].Path
}

// sortLocations orders locations by path, then commit date, and drops
// duplicates.
func sortLocations(locations []PathLocation) []PathLocation {
	key := func(l PathLocation) string {
		return l.Path + "\x00" + deref(l.CommitDate) + "\x00" + deref(l.Commit)
	}
	slices.SortFunc(locations, func(a, b PathLocation) int { return cmp.Compare(key(a), key(b)) })
	return slices.CompactFunc(locations, func(a, b PathLocation) bool { return key(a) == key(b) })
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// pathLocations converts a provenance into locations relative to root.
func pathLocations(root string, rootIsDir bool, prov types.Provenance) []PathLocation {
	switch p := prov.(type) {
	case types.FileProvenance:
		return []PathLocation{{Path: relPath(root, rootIsDir, p.FilePath)}}
	case types.ArchiveProvenance:
		path := relPath(root, rootIsDir, p.ArchivePath) + "!" + strings.Join(p.Members(), "!")
		return []PathLocation{{Path: path}}
	case types.GitProvenance:
		repo := p.RepoRoot
		if repo == "" {
			repo = p.RepoPath
		}
		top := p.RepoTop
		if top == "" {
			top = repo
		}
		gitLoc := func(path string, commit *types.CommitMetadata, workingTree bool) PathLocation {
			base := top
			if workingTree || commit == nil {
				base = repo
			}
			loc := PathLocation{Path: joinRel(root, base, path)}
			if commit != nil && !workingTree {
				id := commit.CommitID
				loc.Commit = &id
				when := commit.CommitterTimestamp
				if when.IsZero() {
					when = commit.AuthorTimestamp
				}
				if !when.IsZero() {
					date := when.UTC().Format(time.RFC3339)
					loc.CommitDate = &date
				}
			}
			return loc
		}
		if len(p.Locations) == 0 {
			return []PathLocation{gitLoc(p.BlobPath, p.Commit, false)}
		}
		locations := make([]PathLocation, 0, len(p.Locations))
		for _, l := range p.Locations {
			locations = append(locations, gitLoc(l.Path, l.Commit, l.WorkingTree))
		}
		return locations
	default:
		return []PathLocation{{Path: prov.Path()}}
	}
}

// relPath returns path relative to the scanned directory, or the file's name
// when a single file was scanned. Separators are "/".
func relPath(root string, rootIsDir bool, path string) string {
	if !rootIsDir {
		return filepath.Base(path)
	}
	if rel, err := filepath.Rel(root, path); err == nil && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(path)
}

// joinRel returns a repository-relative path as a path relative to root: a
// repository below root contributes its directory.
func joinRel(root, repo, path string) string {
	path = filepath.ToSlash(path)
	if repo == "" || !filepath.IsAbs(repo) {
		return path
	}
	rel, err := filepath.Rel(root, repo)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return path
	}
	return filepath.ToSlash(rel) + "/" + path
}

// requestConfig is the server's scan_path config for root, with the
// request's own max_file_size, extract_archives and ignore_file, when given,
// taking precedence.
func (s *Server) requestConfig(root string, p ScanPathPayload) enum.Config {
	config := s.pathConfig
	config.Root = root
	if p.MaxFileSize > 0 {
		config.MaxFileSize = p.MaxFileSize
	}
	if p.ExtractArchives != "" {
		config.ExtractArchives = p.ExtractArchives
	}
	if p.IgnoreFile != "" {
		config.IgnoreFile = p.IgnoreFile
	}
	return config
}
