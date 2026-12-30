package enum

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/partial"
	registrytypes "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/praetorian-inc/titus/pkg/types"
)

const (
	dockerRegistryStoragePath = "docker/registry/v2/"
	maxRegistryZIPMetadata    = 100 << 20
	maxRegistryZIPIndexDepth  = 32
)

// IsLocalDockerRegistryZIP reports whether the target names a local .zip
// file. The archive's Docker Distribution layout is checked on enumeration.
func IsLocalDockerRegistryZIP(target string) bool {
	if !strings.EqualFold(filepath.Ext(target), ".zip") {
		return false
	}
	info, err := os.Stat(target)
	return err == nil && info.Mode().IsRegular()
}

type dockerRegistryZIP struct {
	blobs          map[v1.Hash]*zip.File
	tags           map[string]*zip.File
	missingForeign map[v1.Hash]bool
	cache          *registryZIPCache
}

// EnumerateRegistryZIPs reads multiple registry archives as one scan. The
// repeated callback records another location for content already delivered to
// callback. The cache retains locations and metadata structure, not file bytes.
func (e *DockerImageEnumerator) EnumerateRegistryZIPs(ctx context.Context, filenames []string, callback blobCallback, repeated func(types.BlobID, int64, types.Provenance) error) error {
	var budget *int
	if e.RegistryImageLimit > 0 {
		remaining := e.RegistryImageLimit
		budget = &remaining
	}
	var cache *registryZIPCache
	if repeated != nil {
		cache = &registryZIPCache{
			layers:   make(map[registryZIPKey][]registryZIPRecord),
			metadata: make(map[registryZIPMetadataKey]registryZIPMetadata),
			repeated: repeated,
		}
	}
	e.layerCounts = new(dockerLayerCounts)
	for i, filename := range filenames {
		if budget != nil && *budget == 0 {
			break
		}
		if len(filenames) > 1 && e.ProgressFunc != nil {
			e.ProgressFunc("Registry ZIP %d/%d", i+1, len(filenames))
		}
		if err := e.enumerateRegistryZIP(ctx, filename, callback, cache, budget); err != nil {
			return err
		}
	}
	if e.ProgressFunc != nil && cache != nil {
		e.ProgressFunc("%s", e.layerCounts.summary(int64(cache.reusedLayers)))
	}
	return nil
}

func (e *DockerImageEnumerator) enumerateRegistryZIP(ctx context.Context, filename string, callback blobCallback, cache *registryZIPCache, budget *int) error {
	if e.ProgressFunc != nil {
		e.ProgressFunc("Opening registry ZIP %s", filepath.Base(filename))
	}
	reader, err := zip.OpenReader(filename)
	// Windows exports use backslashes. ZIP entries are read in place and
	// normalized for lookup. No archive entry is written to the filesystem.
	if err != nil && !(reader != nil && errors.Is(err, zip.ErrInsecurePath)) {
		return fmt.Errorf("opening Docker registry ZIP %q: %w", filename, err)
	}
	defer reader.Close()

	archive, err := indexDockerRegistryZIP(ctx, reader.File)
	if err != nil {
		return fmt.Errorf("reading Docker registry ZIP %q: %w", filename, err)
	}
	archive.cache = cache
	tags := make([]string, 0, len(archive.tags))
	repositories := make(map[string]struct{})
	for tag := range archive.tags {
		tags = append(tags, tag)
		repo, _, _ := strings.Cut(tag, ":")
		repositories[repo] = struct{}{}
	}
	slices.Sort(tags)
	if e.ProgressFunc != nil {
		e.ProgressFunc("Registry ZIP contains %d tagged images across %d repositories", len(tags), len(repositories))
	}
	if budget != nil && len(tags) > *budget {
		tags = tags[:*budget]
	}
	oversized := 0
	for i, tag := range tags {
		link, err := readRegistryZIPEntry(archive.tags[tag], 256)
		if err != nil {
			return fmt.Errorf("reading tag link for %s: %w", tag, err)
		}
		digest, err := v1.NewHash(strings.TrimSpace(string(link)))
		if err != nil {
			return fmt.Errorf("reading tag digest for %s: %w", tag, err)
		}
		if e.RegistryMaxImageBytes > 0 {
			size, err := archive.compressedSize(ctx, digest)
			if err != nil {
				return fmt.Errorf("checking compressed size of %s: %w", tag, err)
			}
			if size > e.RegistryMaxImageBytes {
				oversized++
				if e.ProgressFunc != nil {
					e.ProgressFunc("Skipping oversized image %s: %.2f MB compressed exceeds %.2f MB limit", tag, float64(size)/1e6, float64(e.RegistryMaxImageBytes)/1e6)
					e.ProgressFunc("%d/%d images processed", i+1, len(tags))
				}
				if budget != nil {
					*budget -= 1
				}
				continue
			}
		}
		image := &DockerImageEnumerator{
			Image:       filepath.ToSlash(filename) + "/" + tag,
			WarnFunc:    e.WarnFunc,
			config:      e.config,
			LayerState:  e.LayerState,
			layerCounts: e.layerCounts,
		}
		if err := archive.scanManifest(ctx, image, digest, 0, make(map[v1.Hash]bool), callback); err != nil {
			return fmt.Errorf("scanning %s in Docker registry ZIP %q: %w", tag, filename, err)
		}
		if e.ProgressFunc != nil {
			e.ProgressFunc("Finished reading image %d/%d %s", i+1, len(tags), tag)
		}
		if budget != nil {
			*budget -= 1
		}
	}
	if oversized > 0 && e.ProgressFunc != nil {
		e.ProgressFunc("Skipped %d oversized images", oversized)
	}
	return nil
}

func indexDockerRegistryZIP(ctx context.Context, entries []*zip.File) (*dockerRegistryZIP, error) {
	archive := &dockerRegistryZIP{
		blobs:          make(map[v1.Hash]*zip.File),
		tags:           make(map[string]*zip.File),
		missingForeign: make(map[v1.Hash]bool),
	}
	var root string
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		filename := strings.TrimPrefix(strings.ReplaceAll(entry.Name, "\\", "/"), "./")
		if !entry.Mode().IsRegular() || !fs.ValidPath(filename) {
			continue
		}
		prefix, relative, ok := strings.Cut(filename, dockerRegistryStoragePath)
		if !ok || (prefix != "" && !strings.HasSuffix(prefix, "/")) {
			continue
		}
		if len(archive.blobs)+len(archive.tags) == 0 {
			root = prefix
		}
		switch {
		case strings.HasPrefix(relative, "blobs/sha256/"):
			shard, hexAndFile, _ := strings.Cut(strings.TrimPrefix(relative, "blobs/sha256/"), "/")
			hex, ok := strings.CutSuffix(hexAndFile, "/data")
			if !ok {
				continue
			}
			digest, err := v1.NewHash("sha256:" + hex)
			if err != nil || shard != digest.Hex[:2] {
				return nil, fmt.Errorf("invalid registry blob path %q", entry.Name)
			}
			if archive.blobs[digest] != nil {
				return nil, fmt.Errorf("duplicate registry blob %s", digest)
			}
			archive.blobs[digest] = entry
		case strings.HasPrefix(relative, "repositories/"):
			repo, tagPath, _ := strings.Cut(strings.TrimPrefix(relative, "repositories/"), "/_manifests/tags/")
			tag, ok := strings.CutSuffix(tagPath, "/current/link")
			if !ok {
				continue
			}
			if !dockerRepositoryPattern.MatchString(repo) || !dockerTagPattern.MatchString(tag) {
				return nil, fmt.Errorf("invalid registry tag path %q", entry.Name)
			}
			ref := repo + ":" + tag
			if archive.tags[ref] != nil {
				return nil, fmt.Errorf("duplicate registry tag %s", ref)
			}
			archive.tags[ref] = entry
		default:
			continue
		}
		if prefix != root {
			return nil, fmt.Errorf("ZIP contains more than one Docker registry storage root")
		}
	}
	if len(archive.tags) == 0 {
		return nil, fmt.Errorf("no Docker Distribution repository tag links found")
	}
	return archive, nil
}

type registryZIPManifest struct {
	v1.Manifest
	ArtifactType string          `json:"artifactType"`
	Blobs        []v1.Descriptor `json:"blobs"`
	Manifests    []v1.Descriptor `json:"manifests"`
	FSLayers     []struct {
		BlobSum v1.Hash `json:"blobSum"`
	} `json:"fsLayers"`
}

// The ZIP size and checksum distinguish different stored bytes, including
// schema 1 manifests whose digest can omit the signature envelope.
type registryZIPKey struct {
	digest v1.Hash
	size   uint64
	crc32  uint32
}

func registryZIPBlobKey(digest v1.Hash, entry *zip.File) registryZIPKey {
	return registryZIPKey{digest, entry.UncompressedSize64, entry.CRC32}
}

type registryZIPMetadataKey struct {
	registryZIPKey
	manifest bool
}

type registryZIPRecord struct {
	id     types.BlobID
	size   int64
	path   string
	member string
}

type registryZIPMetadata struct {
	manifest *registryZIPManifest
	records  []registryZIPRecord
}

type registryZIPCache struct {
	layers       map[registryZIPKey][]registryZIPRecord
	metadata     map[registryZIPMetadataKey]registryZIPMetadata
	repeated     func(types.BlobID, int64, types.Provenance) error
	reusedLayers int
}

func (a *dockerRegistryZIP) scanManifest(ctx context.Context, image *DockerImageEnumerator, digest v1.Hash, depth int, seen map[v1.Hash]bool, callback blobCallback) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if seen[digest] {
		return nil
	}
	if depth > maxRegistryZIPIndexDepth {
		return fmt.Errorf("manifest index nesting exceeds %d at %s", maxRegistryZIPIndexDepth, digest)
	}
	seen[digest] = true
	dir := ""
	if depth > 0 {
		dir = path.Join("manifests", digest.String())
	}
	manifest, err := a.scanMetadata(ctx, image, digest, dir, "manifest.json", callback)
	if err != nil {
		return fmt.Errorf("reading manifest: %w", err)
	}
	artifact := dockerArtifact{MediaType: string(manifest.MediaType), ArtifactType: manifest.ArtifactType, Config: manifest.Config}
	if artifact.isArtifact() {
		if manifest.Config.Digest != (v1.Hash{}) {
			if _, err := a.scanMetadata(ctx, image, manifest.Config.Digest, dir, "config.json", callback); err != nil {
				return err
			}
		}
		for _, d := range append(append([]v1.Descriptor{}, manifest.Blobs...), manifest.Layers...) {
			if err := a.scanArtifactBlob(ctx, image, dir, d, callback); err != nil {
				return err
			}
		}
		return nil
	}
	switch {
	case manifest.SchemaVersion == 1:
		// Schema 1 layers were read from fsLayers.
	case manifest.SchemaVersion == 2 && (manifest.MediaType.IsIndex() || manifest.Manifests != nil):
		for _, child := range manifest.Manifests {
			if err := a.scanManifest(ctx, image, child.Digest, depth+1, seen, callback); err != nil {
				return err
			}
		}
		return nil
	case manifest.SchemaVersion == 2:
		if manifest.Config.Digest != (v1.Hash{}) {
			if _, err := a.scanMetadata(ctx, image, manifest.Config.Digest, dir, "config.json", callback); err != nil {
				return fmt.Errorf("reading image config: %w", err)
			}
		}
	default:
		return fmt.Errorf("unsupported manifest schema version %d for %s", manifest.SchemaVersion, digest)
	}
	return a.scanLayers(ctx, image, dir, manifest.Layers, callback)
}

func (a *dockerRegistryZIP) scanArtifactBlob(ctx context.Context, image *DockerImageEnumerator, dir string, d v1.Descriptor, callback blobCallback) error {
	return image.scanTrackedLayer(ctx, d.Digest.String(), func() error {
		entry := a.blobs[d.Digest]
		if entry == nil {
			return fmt.Errorf("artifact blob %s is missing from archive", d.Digest)
		}
		limit := image.config.MaxFileSize
		if limit > 0 && entry.UncompressedSize64 > uint64(limit) {
			image.config.countOversized()
			return nil
		}
		if limit <= 0 {
			limit = int64(entry.UncompressedSize64)
		}
		raw, err := readRegistryZIPEntry(entry, limit)
		if err != nil {
			return err
		}
		return image.emitArtifactBlob(ctx, raw, path.Join(dir, "blobs", d.Digest.String()), d, callback)
	})
}

func (a *dockerRegistryZIP) scanLayers(ctx context.Context, image *DockerImageEnumerator, dir string, descriptors []v1.Descriptor, callback blobCallback) error {
	layers := make([]v1.Layer, 0, len(descriptors))
	pending := make(map[v1.Hash]*[]registryZIPRecord)
	base := dockerArchivePath(image.Image, "")
	for _, descriptor := range descriptors {
		foreign := !descriptor.MediaType.IsDistributable() || descriptor.MediaType == "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd"
		entry := a.blobs[descriptor.Digest]
		switch {
		case entry == nil && foreign:
			if !a.missingForeign[descriptor.Digest] && image.WarnFunc != nil {
				image.WarnFunc("foreign layer %s is absent from %s", descriptor.Digest, image.Image)
			}
			a.missingForeign[descriptor.Digest] = true
		case entry == nil:
			return fmt.Errorf("layer blob %s is missing from the archive", descriptor.Digest)
		case descriptor.MediaType == "" || descriptor.MediaType.IsLayer() || foreign:
			if a.cache != nil {
				if pending[descriptor.Digest] != nil {
					continue
				}
				key := registryZIPBlobKey(descriptor.Digest, entry)
				if records, ok := a.cache.layers[key]; ok {
					layerPath := base + descriptor.Digest.String()
					for _, record := range records {
						prov := types.ArchiveProvenance{ArchivePath: layerPath + record.path, MemberPath: record.member}
						if err := a.cache.repeated(record.id, record.size, prov); err != nil {
							return err
						}
					}
					a.cache.reusedLayers++
					continue
				}
				pending[descriptor.Digest] = new([]registryZIPRecord)
			}
			layer, err := partial.CompressedToLayer(registryZIPLayer{entry: entry, descriptor: descriptor})
			if err != nil {
				return err
			}
			layers = append(layers, layer)
		default:
			// Attestations, signatures, and SBOMs can use an ordinary image
			// config, with payloads that are not filesystem layers.
			if err := a.scanArtifactBlob(ctx, image, dir, descriptor, callback); err != nil {
				return err
			}
		}
	}
	err := image.scanLayers(ctx, layers, true, func(ctx context.Context, layer v1.Layer) error {
		visit := callback
		if a.cache != nil {
			digest, err := layer.Digest()
			if err != nil {
				return err
			}
			records := pending[digest]
			layerPath := base + digest.String()
			// Each digest is assigned to one reader, so each slice has one writer.
			visit = func(content []byte, id types.BlobID, prov types.Provenance) error {
				archive := prov.(types.ArchiveProvenance)
				*records = append(*records, registryZIPRecord{
					id: id, size: int64(len(content)), member: archive.MemberPath,
					path: strings.Clone(strings.TrimPrefix(archive.ArchivePath, layerPath)),
				})
				return callback(content, id, prov)
			}
		}
		return image.scanLayer(ctx, layer, true, visit)
	})
	if err != nil {
		return err
	}
	for digest, records := range pending {
		a.cache.layers[registryZIPBlobKey(digest, a.blobs[digest])] = *records
	}
	return nil
}

func (a *dockerRegistryZIP) scanMetadata(ctx context.Context, image *DockerImageEnumerator, digest v1.Hash, dir, filename string, callback blobCallback) (*registryZIPManifest, error) {
	entry := a.blobs[digest]
	if entry == nil {
		return nil, fmt.Errorf("blob %s is missing from the archive", digest)
	}
	isManifest := filename == "manifest.json"
	key := registryZIPMetadataKey{registryZIPBlobKey(digest, entry), isManifest}
	if a.cache != nil {
		if metadata, ok := a.cache.metadata[key]; ok {
			for _, record := range metadata.records {
				if err := a.cache.repeated(record.id, record.size, image.metadataProvenance(path.Join(dir, record.path))); err != nil {
					return nil, err
				}
			}
			return metadata.manifest, nil
		}
	}
	raw, err := readRegistryZIPEntry(entry, maxRegistryZIPMetadata)
	if err != nil {
		return nil, err
	}
	var metadata registryZIPMetadata
	if isManifest {
		manifest := new(registryZIPManifest)
		if err := json.Unmarshal(raw, manifest); err != nil {
			return nil, fmt.Errorf("decoding manifest %s: %w", digest, err)
		}
		for _, layer := range manifest.FSLayers {
			manifest.Layers = append(manifest.Layers, v1.Descriptor{Digest: layer.BlobSum})
		}
		metadata.manifest = manifest
	}
	visit := callback
	if a.cache != nil {
		base := dockerArchivePath(image.Image, "")
		if dir != "" {
			base += dir + "/"
		}
		visit = func(content []byte, id types.BlobID, prov types.Provenance) error {
			metadata.records = append(metadata.records, registryZIPRecord{id: id, size: int64(len(content)), path: strings.TrimPrefix(prov.Path(), base)})
			return callback(content, id, prov)
		}
	}
	if err := image.emitMetadata(ctx, raw, path.Join(dir, filename), visit); err != nil {
		return nil, err
	}
	if isManifest && metadata.manifest.SchemaVersion == 1 {
		if err := image.emitSchema1History(ctx, raw, dir, visit); err != nil {
			return nil, err
		}
	}
	if a.cache != nil {
		a.cache.metadata[key] = metadata
	}
	return metadata.manifest, nil
}

func readRegistryZIPEntry(entry *zip.File, maxBytes int64) ([]byte, error) {
	if entry.UncompressedSize64 > uint64(maxBytes) {
		return nil, fmt.Errorf("ZIP entry %q exceeds %d bytes", entry.Name, maxBytes)
	}
	reader, err := entry.Open()
	if err != nil {
		return nil, fmt.Errorf("opening ZIP entry %q: %w", entry.Name, err)
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading ZIP entry %q: %w", entry.Name, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("ZIP entry %q exceeds %d bytes", entry.Name, maxBytes)
	}
	return data, nil
}

type registryZIPLayer struct {
	entry      *zip.File
	descriptor v1.Descriptor
}

func (l registryZIPLayer) Digest() (v1.Hash, error) { return l.descriptor.Digest, nil }
func (l registryZIPLayer) MediaType() (registrytypes.MediaType, error) {
	return l.descriptor.MediaType, nil
}
func (l registryZIPLayer) Size() (int64, error)               { return int64(l.entry.UncompressedSize64), nil }
func (l registryZIPLayer) Compressed() (io.ReadCloser, error) { return l.entry.Open() }
