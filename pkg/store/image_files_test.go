//go:build !wasm

package store

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

func imageLayerName(c string) string { return "sha256:" + strings.Repeat(c, 64) }

func TestSplitImagePath(t *testing.T) {
	a, b := imageLayerName("a"), imageLayerName("b")
	for path, want := range map[string][3]string{
		"docker://r.example/app:1/" + a:                  {"docker://r.example/app:1", a, ""},
		"docker://r.example/app:1/" + a + ":x/y.zip":     {"docker://r.example/app:1", a, ":x/y.zip"},
		"docker://r.example/app@" + b + "/" + a:          {"docker://r.example/app@" + b, a, ""},
		"docker://r.example/blobs:1/" + a:                {"docker://r.example/blobs:1", a, ""},
		"docker://r.example/app:1/blobs/" + a:            {},
		"docker://r.example/app:1/sha256:abc":            {},
		"docker://r.example/app:1/" + a[:len(a)-1] + "g": {},
		"docker://r.example/app:1/config.json":           {},
		"dir/" + a:                                       {},
	} {
		image, layer, rest, ok := splitImagePath(path)
		require.Equal(t, want, [3]string{image, layer, rest}, path)
		require.Equal(t, want[0] != "", ok, path)
		if ok {
			require.Equal(t, path, image+"/"+layer+rest)
		}
	}
}

// imageTestProvenance is every kind of location, with files shared by images.
func imageTestProvenance() []types.Provenance {
	a, b := imageLayerName("a"), imageLayerName("b")
	provs := []types.Provenance{
		types.FileProvenance{FilePath: "k.pem"},
		types.GitProvenance{RepoPath: "github.com/acme/api", Host: "github.com", BlobPath: "k.pem", Commit: &types.CommitMetadata{CommitID: "c1", AuthorName: "A"}},
		types.ExtendedProvenance{Payload: map[string]any{"source": "docker", "path": "docker://r/app:1/config.json"}},
		types.ArchiveProvenance{ArchivePath: "src/z.zip", MemberPath: "k.pem"},
		types.ArchiveProvenance{ArchivePath: "docker://r/art:1/blobs/" + a, MemberPath: "k.pem"},
	}
	for i := range 5 {
		image := fmt.Sprintf("docker://r/app:%d/", i)
		provs = append(provs,
			types.ArchiveProvenance{ArchivePath: image + a, MemberPath: "etc/k.pem"},
			types.ArchiveProvenance{ArchivePath: image + a + ":lib/x.whl", MemberPath: "k.pem"},
			types.ArchiveProvenance{ArchivePath: image + b, MemberPath: "odd 'name'\xff:x"})
	}
	return provs
}

type imageReads struct {
	provs   []types.Provenance
	occs    []types.Occurrence
	sources []types.SourceRecord
}

func readImages(t *testing.T, s Store, blob types.BlobID) (r imageReads) {
	t.Helper()
	var err error
	r.provs, err = s.GetAllProvenance(blob)
	require.NoError(t, err)
	r.occs, err = s.GetOccurrences(blob)
	require.NoError(t, err)
	r.sources, err = s.ListSources()
	require.NoError(t, err)
	return r
}

func countRows(t *testing.T, s *SQLiteStore, query string) (n int) {
	t.Helper()
	require.NoError(t, s.db.QueryRow(query).Scan(&n))
	return n
}

// The image tables read back exactly what was added, as the memory store does.
func TestImageFilesReadTheSame(t *testing.T) {
	blob := types.ComputeBlobID([]byte("key"))
	mem := NewMemory()
	s, err := NewSQLite(filepath.Join(t.TempDir(), "ds.db"))
	require.NoError(t, err)
	defer func() { _ = s.Close() }()
	for _, st := range []Store{mem, s} {
		require.NoError(t, st.AddBlob(blob, 3))
		for range 2 { // Adding again changes nothing.
			require.NoError(t, st.ExecBatch(func(tx Store) error {
				for _, p := range imageTestProvenance() {
					if err := tx.AddProvenance(blob, p); err != nil {
						return err
					}
					if err := tx.AddOccurrences(blob, LocationRows(p)); err != nil {
						return err
					}
				}
				return nil
			}))
		}
	}
	want := readImages(t, mem, blob)
	require.Len(t, want.provs, 20)
	got := readImages(t, s, blob)
	require.Equal(t, want.provs, got.provs)
	require.Equal(t, want.occs, got.occs)
	require.Equal(t, want.sources, got.sources)
	require.Equal(t, 5, countRows(t, s, "SELECT COUNT(*) FROM provenance"))
	require.Equal(t, 3, countRows(t, s, "SELECT COUNT(*) FROM image_files"))
	require.Equal(t, 10, countRows(t, s, "SELECT COUNT(*) FROM image_layer_refs"))
}

// A datastore of an older version reads the same before, during and after its
// conversion, and git, file and other locations stay where they are.
func TestCompact(t *testing.T) {
	blob := types.ComputeBlobID([]byte("key"))
	path := filepath.Join(t.TempDir(), "ds.db")
	s, err := NewSQLite(path)
	require.NoError(t, err)
	defer func() { _ = s.Close() }()
	require.NoError(t, s.AddBlob(blob, 3))
	for _, p := range imageTestProvenance() {
		if a, ok := p.(types.ArchiveProvenance); ok {
			_, err := s.db.Exec("INSERT INTO provenance (blob_id, type, path, repo_path, commit_hash, host) VALUES (?, 'archive', ?, ?, '', '')", blob.Hex(), a.ArchivePath, a.MemberPath)
			require.NoError(t, err)
		} else {
			require.NoError(t, s.AddProvenance(blob, p))
		}
		require.NoError(t, s.AddOccurrences(blob, types.OccurrencesOf(p)))
	}
	want := readImages(t, s, blob)
	require.Len(t, want.provs, 20)
	require.Equal(t, 20, countRows(t, s, "SELECT COUNT(*) FROM provenance"))

	// A later scan adds a location that the old rows hold already.
	require.NoError(t, s.AddProvenance(blob, types.ArchiveProvenance{ArchivePath: "docker://r/app:1/" + imageLayerName("a"), MemberPath: "etc/k.pem"}))
	require.Equal(t, want, readImages(t, s, blob))

	for _, moved := range []int64{15, 0} {
		n, err := s.Compact(nil)
		require.NoError(t, err)
		require.Equal(t, moved, n)
		require.Equal(t, want, readImages(t, s, blob))
	}
	require.Equal(t, 5, countRows(t, s, "SELECT COUNT(*) FROM provenance"))
	require.Equal(t, 5, countRows(t, s, "SELECT COUNT(*) FROM blob_locations"))
}

func TestLinkImageLayer(t *testing.T) {
	blob := types.ComputeBlobID([]byte("key"))
	s, err := NewSQLite(filepath.Join(t.TempDir(), "ds.db"))
	require.NoError(t, err)
	defer func() { _ = s.Close() }()
	a := imageLayerName("a")
	require.NoError(t, s.LinkImageLayer("docker://r/app:0/"+a))
	require.Zero(t, countRows(t, s, "SELECT COUNT(*) FROM image_names"), "a layer without files needs no rows")
	require.NoError(t, s.AddBlob(blob, 3))
	require.NoError(t, s.AddProvenance(blob, types.ArchiveProvenance{ArchivePath: "docker://r/app:1/" + a, MemberPath: "k.pem"}))
	require.NoError(t, s.LinkImageLayer("docker://r/app:2/"+a))
	provs, err := s.GetAllProvenance(blob)
	require.NoError(t, err)
	require.Equal(t, []types.Provenance{
		types.ArchiveProvenance{ArchivePath: "docker://r/app:1/" + a, MemberPath: "k.pem"},
		types.ArchiveProvenance{ArchivePath: "docker://r/app:2/" + a, MemberPath: "k.pem"},
	}, provs)
}
