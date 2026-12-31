//go:build !wasm

package store

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/praetorian-inc/titus/pkg/types"
)

// The CROSS JOINs fix the join order: from a blob to its images.
const selectImageFiles = `SELECT n.name || '/' || l.name || p.archive, p.member
	FROM image_blobs b
	CROSS JOIN image_files f ON f.blob = b.id
	CROSS JOIN image_layers l ON l.id = f.layer
	CROSS JOIN image_paths p ON p.id = f.path
	CROSS JOIN image_layer_refs r ON r.layer = f.layer
	CROSS JOIN image_names n ON n.id = r.image`

const layerDigestLen = len("sha256:") + 64

// splitImagePath splits the archive path of a file in an image layer,
// docker://IMAGE/sha256:DIGEST[REST], so that image + "/" + layer + rest is the
// path again. Other archive paths are not ok. Neither are artifact blobs
// (IMAGE/blobs/sha256:DIGEST), whose file names depend on the image as well.
func splitImagePath(path string) (image, layer, rest string, ok bool) {
	if !strings.HasPrefix(path, "docker://") {
		return "", "", "", false
	}
	i := strings.Index(path, "/sha256:")
	if i < 0 || len(path) < i+1+layerDigestLen {
		return "", "", "", false
	}
	image, layer, rest = path[:i], path[i+1:i+1+layerDigestLen], path[i+1+layerDigestLen:]
	if strings.HasSuffix(image, "/blobs") || strings.Trim(layer[len("sha256:"):], "0123456789abcdef") != "" {
		return "", "", "", false
	}
	return image, layer, rest, true
}

type imagePathKey struct{ archive, member string }

// imageIDs caches row IDs within one transaction.
type imageIDs struct {
	images, layers, blobs map[string]int64
	paths                 map[imagePathKey]int64
	refs                  map[[2]int64]bool
}

func newImageIDs() *imageIDs {
	return &imageIDs{
		images: map[string]int64{}, layers: map[string]int64{}, blobs: map[string]int64{},
		paths: map[imagePathKey]int64{}, refs: map[[2]int64]bool{},
	}
}

// rowID returns the ID of the row that query selects, inserting it if missing.
// Outside a transaction another worker can insert the same row in between, so
// insert must ignore a conflict; the row is then read again.
func rowID[K comparable](e dbLike, cache map[K]int64, key K, query, insert string, args ...any) (int64, error) {
	if id, ok := cache[key]; ok {
		return id, nil
	}
	var id int64
	err := e.QueryRow(query, args...).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		var res sql.Result
		var added int64
		if res, err = e.Exec(insert, args...); err == nil {
			added, err = res.RowsAffected()
		}
		if err == nil && added > 0 {
			id, err = res.LastInsertId()
		} else if err == nil {
			err = e.QueryRow(query, args...).Scan(&id)
		}
	}
	if err != nil {
		return 0, err
	}
	cache[key] = id
	return id, nil
}

func (s *SQLiteStore) imageIDs() *imageIDs {
	if s.ids != nil {
		return s.ids
	}
	return newImageIDs()
}

func (s *SQLiteStore) addImageFile(blob, image, layer, archive, member string) error {
	ids := s.imageIDs()
	layerID, err := rowID(s.e, ids.layers, layer, "SELECT id FROM image_layers WHERE name = ?", "INSERT OR IGNORE INTO image_layers (name) VALUES (?)", layer)
	if err != nil {
		return err
	}
	blobID, err := rowID(s.e, ids.blobs, blob, "SELECT id FROM image_blobs WHERE blob_id = ?", "INSERT OR IGNORE INTO image_blobs (blob_id) VALUES (?)", blob)
	if err != nil {
		return err
	}
	pathID, err := rowID(s.e, ids.paths, imagePathKey{archive, member}, "SELECT id FROM image_paths WHERE archive = ? AND member = ?", "INSERT OR IGNORE INTO image_paths (archive, member) VALUES (?, ?)", archive, member)
	if err != nil {
		return err
	}
	if _, err := s.e.Exec("INSERT OR IGNORE INTO image_files (blob, layer, path) VALUES (?, ?, ?)", blobID, layerID, pathID); err != nil {
		return err
	}
	return s.linkImage(ids, image, layerID)
}

func (s *SQLiteStore) linkImage(ids *imageIDs, image string, layerID int64) error {
	imageID, err := rowID(s.e, ids.images, image, "SELECT id FROM image_names WHERE name = ?", "INSERT OR IGNORE INTO image_names (name) VALUES (?)", image)
	if err != nil {
		return err
	}
	ref := [2]int64{layerID, imageID}
	if ids.refs[ref] {
		return nil
	}
	if _, err := s.e.Exec("INSERT OR IGNORE INTO image_layer_refs (layer, image) VALUES (?, ?)", layerID, imageID); err != nil {
		return err
	}
	ids.refs[ref] = true
	return nil
}

// LinkImageLayer implements Store.
func (s *SQLiteStore) LinkImageLayer(archivePath string) error {
	image, layer, _, ok := splitImagePath(archivePath)
	if !ok {
		return nil
	}
	var layerID int64
	err := s.e.QueryRow("SELECT id FROM image_layers WHERE name = ?", layer).Scan(&layerID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // No file of this layer is recorded.
	}
	if err != nil {
		return err
	}
	return s.linkImage(s.imageIDs(), image, layerID)
}

// imageFiles returns the image locations of a blob.
func (s *SQLiteStore) imageFiles(blob string) ([]types.Provenance, error) {
	rows, err := s.e.Query(selectImageFiles+" WHERE b.blob_id = ?", blob)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []types.Provenance
	for rows.Next() {
		var p types.ArchiveProvenance
		if err := rows.Scan(&p.ArchivePath, &p.MemberPath); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// withImageFiles adds a blob's image locations to its provenance rows, which
// hold some of them too in a datastore that was not compacted.
func (s *SQLiteStore) withImageFiles(blob string, provs []types.Provenance) ([]types.Provenance, error) {
	files, err := s.imageFiles(blob)
	if err != nil || len(files) == 0 {
		return provs, err
	}
	all := sortedProvenance(append(provs, files...))
	return slices.CompactFunc(all, func(a, b types.Provenance) bool {
		x, ok := a.(types.ArchiveProvenance)
		y, ok2 := b.(types.ArchiveProvenance)
		return ok && ok2 && x == y
	}), nil
}

func (s *SQLiteStore) imageSources() ([]types.SourceRecord, error) {
	rows, err := s.e.Query(selectImageFiles)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	seen := make(map[types.SourceRecord]bool)
	var out []types.SourceRecord
	for rows.Next() {
		k := provenanceRowKey{kind: "archive"}
		if err := rows.Scan(&k.path, &k.repoPath); err != nil {
			return nil, err
		}
		if r := provenanceSource(k, "", true); !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

const compactBatch = 50000

// Compact moves image locations that older versions wrote to provenance and
// blob_locations into the image tables, then shrinks the file. It returns how
// many locations it moved. Interrupting it is safe: moved and unmoved locations
// read the same, and the next call moves the rest.
func (s *SQLiteStore) Compact(progress func(done, total int64)) (int64, error) {
	var total int64
	const old = "type = 'archive' AND path >= 'docker://' AND path < 'docker:/0'"
	if err := s.db.QueryRow("SELECT COUNT(*) FROM provenance WHERE " + old).Scan(&total); err != nil {
		return 0, err
	}
	var copies bool
	if err := s.db.QueryRow("SELECT EXISTS (SELECT 1 FROM blob_locations WHERE kind = 'archive')").Scan(&copies); err != nil {
		return 0, err
	}
	ids := newImageIDs()
	var last, done, moved int64
	for {
		type row struct {
			id                 int64
			blob, path, member string
		}
		var batch []row
		rows, err := s.db.Query("SELECT id, blob_id, path, COALESCE(repo_path, '') FROM provenance WHERE id > ? AND "+old+" ORDER BY id LIMIT ?", last, compactBatch)
		if err != nil {
			return moved, err
		}
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.blob, &r.path, &r.member); err != nil {
				_ = rows.Close()
				return moved, err
			}
			batch = append(batch, r)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return moved, err
		}
		if len(batch) == 0 {
			break
		}
		last = batch[len(batch)-1].id
		tx, err := s.db.Begin()
		if err != nil {
			return moved, err
		}
		count := int64(0)
		err = func() error {
			t := &SQLiteStore{e: tx, ids: ids}
			for _, r := range batch {
				image, layer, rest, ok := splitImagePath(r.path)
				if !ok {
					continue
				}
				if err := t.addImageFile(r.blob, image, layer, rest, r.member); err != nil {
					return err
				}
				if _, err := tx.Exec("DELETE FROM provenance WHERE id = ?", r.id); err != nil {
					return err
				}
				if copies {
					path := types.ArchiveProvenance{ArchivePath: r.path, MemberPath: r.member}.Path()
					if _, err := tx.Exec("DELETE FROM blob_locations WHERE blob_id = ? AND kind = 'archive' AND repository = '' AND path = ?", r.blob, path); err != nil {
						return err
					}
				}
				count++
			}
			return tx.Commit()
		}()
		if err != nil {
			_ = tx.Rollback()
			return moved, fmt.Errorf("moving image locations: %w", err)
		}
		moved += count
		done += int64(len(batch))
		if progress != nil {
			progress(done, total)
		}
	}
	if _, err := s.db.Exec("VACUUM"); err != nil {
		return moved, fmt.Errorf("shrinking the datastore: %w", err)
	}
	_, err := s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	return moved, err
}
