package enum

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/praetorian-inc/titus/pkg/types"
)

const ociArtifactMediaType = "application/vnd.oci.artifact.manifest.v1+json"

// Preserve the client's image Accept values and its authentication, retry,
// digest verification, and redirect handling while enabling artifact manifests.
type artifactAcceptTransport struct{ next http.RoundTripper }

func (t artifactAcceptTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.Contains(req.URL.Path, "/manifests/") {
		req = req.Clone(req.Context())
		req.Header.Set("Accept", req.Header.Get("Accept")+", "+ociArtifactMediaType)
	}
	return t.next.RoundTrip(req)
}

type dockerArtifact struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	ArtifactType  string            `json:"artifactType"`
	Config        v1.Descriptor     `json:"config"`
	Layers        []v1.Descriptor   `json:"layers"`
	Blobs         []v1.Descriptor   `json:"blobs"`
	Manifests     []v1.Descriptor   `json:"manifests"`
	Annotations   map[string]string `json:"annotations"`
	Raw           []byte            `json:"-"`
}

func (a *dockerArtifact) isArtifact() bool {
	if a.MediaType == ociArtifactMediaType || a.ArtifactType != "" {
		return true
	}
	// Older signatures/SBOMs can use an ordinary image config and omit
	// artifactType. Their layer descriptors still identify non-tar payloads.
	for _, layer := range a.Layers {
		if layer.MediaType != "" && !layer.MediaType.IsLayer() {
			return true
		}
	}
	configType := string(a.Config.MediaType)
	return a.SchemaVersion == 2 && configType != "" && configType != "application/vnd.oci.image.config.v1+json" && configType != "application/vnd.docker.container.image.v1+json"
}
func (a *dockerArtifact) isArtifactIndex() bool {
	for _, d := range a.Manifests {
		if string(d.MediaType) == ociArtifactMediaType || d.ArtifactType != "" || d.Platform == nil || d.Platform.OS == "unknown" {
			return true
		}
	}
	return false
}

// checkDiffIDs handles a registry image whose config does not list a diff ID for
// each layer. Tools such as ORAS push plain files, like VM disk images, with an
// image config and layer media types. When every layer is a named file, it
// returns the image as an artifact; otherwise its layers are read as usual but
// identified by digest.
func (src *imageSource) checkDiffIDs() (*imageSource, error) {
	if src.Image == nil || src.Puller == nil || src.Schema1 {
		return src, nil
	}
	config, err := src.Image.RawConfigFile()
	if err != nil {
		return nil, fmt.Errorf("reading image config: %w", err)
	}
	var parsed struct {
		RootFS struct {
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	_ = json.Unmarshal(config, &parsed) // An unreadable config has no diff IDs.
	raw, err := src.Image.RawManifest()
	if err != nil {
		return nil, fmt.Errorf("reading image manifest: %w", err)
	}
	artifact := dockerArtifact{Raw: raw}
	if err := json.Unmarshal(raw, &artifact); err != nil {
		return nil, fmt.Errorf("decoding image manifest: %w", err)
	}
	if len(artifact.Layers) == len(parsed.RootFS.DiffIDs) {
		return src, nil
	}
	resolved := *src
	unnamed := func(d v1.Descriptor) bool { return d.Annotations["org.opencontainers.image.title"] == "" }
	if slices.ContainsFunc(artifact.Layers, unnamed) {
		resolved.NoDiffIDs = true
	} else {
		resolved.Image, resolved.Artifact = nil, &artifact
	}
	return &resolved, nil
}

func artifactBlobName(d v1.Descriptor) string {
	if title := d.Annotations["org.opencontainers.image.title"]; title != "" {
		return cleanImagePath(title)
	}
	m := string(d.MediaType)
	switch {
	case strings.Contains(m, "tar+gzip") || strings.Contains(m, "tar.gzip"):
		return "blob.tar.gz"
	case strings.Contains(m, "tar+zstd"):
		return "blob.tar.zst"
	case strings.Contains(m, "tar"):
		return "blob.tar"
	case strings.Contains(m, "json"):
		return "blob.json"
	case strings.Contains(m, "yaml"):
		return "blob.yaml"
	case strings.Contains(m, "zip"):
		return "blob.zip"
	default:
		return "blob"
	}
}

func (e *DockerImageEnumerator) emitArtifactBlob(ctx context.Context, content []byte, base string, d v1.Descriptor, callback blobCallback) error {
	// Artifact archives are the payload itself, analogous to image layers.
	// Unpack supported formats by default, using the existing extraction limits.
	image := *e
	if image.config.ExtractLimits == (ExtractionLimits{}) {
		image.config.ExtractLimits = DefaultExtractionLimits()
	}
	if image.config.ExtractArchives == "" {
		image.config.ExtractArchives = "all"
	}
	return image.emitLayerFile(ctx, content, base, artifactBlobName(d), callback)
}

func (e *DockerImageEnumerator) scanArtifact(ctx context.Context, src *imageSource, callback blobCallback, cache *dockerRegistryLayerCache, depth int) error {
	if depth > maxRegistryZIPIndexDepth {
		return fmt.Errorf("artifact index nesting exceeds %d", maxRegistryZIPIndexDepth)
	}
	a := src.Artifact
	if err := e.emitMetadata(ctx, a.Raw, "manifest.json", callback); err != nil {
		return err
	}
	for _, child := range a.Manifests {
		childSource, err := pullDockerImage(ctx, src.Puller, src.Reference.Context().Digest(child.Digest.String()))
		if err != nil {
			return err
		}
		childImage := e.child(child.Digest)
		if childSource.Artifact != nil {
			err = childImage.scanArtifact(ctx, childSource, callback, cache, depth+1)
		} else if cache != nil {
			err = cache.scanImage(ctx, childImage, childSource, callback)
		} else {
			err = childImage.enumerateImage(ctx, childSource, callback)
		}
		if err != nil {
			return err
		}
		e.incomplete = e.incomplete || childImage.incomplete
	}
	if a.Config.Digest != (v1.Hash{}) {
		if err := e.scanArtifactDescriptor(ctx, src, a.Config, true, callback, cache); err != nil {
			return err
		}
	}
	for _, d := range append(append([]v1.Descriptor{}, a.Blobs...), a.Layers...) {
		if err := e.scanArtifactDescriptor(ctx, src, d, false, callback, cache); err != nil {
			return err
		}
	}
	return nil
}

func (e *DockerImageEnumerator) scanArtifactDescriptor(ctx context.Context, src *imageSource, d v1.Descriptor, config bool, callback blobCallback, cache *dockerRegistryLayerCache) error {
	if !config {
		return e.scanTrackedLayer(ctx, d.Digest.String(), func() error {
			return e.readArtifactDescriptor(ctx, src, d, config, callback, cache)
		})
	}
	return e.readArtifactDescriptor(ctx, src, d, config, callback, cache)
}

func (e *DockerImageEnumerator) readArtifactDescriptor(ctx context.Context, src *imageSource, d v1.Descriptor, config bool, callback blobCallback, cache *dockerRegistryLayerCache) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	name := artifactBlobName(d)
	base := path.Join("blobs", d.Digest.String())
	// Extraction depends on the filename; keep different interpretations apart.
	key := fmt.Sprintf("%s/%t/%s", d.Digest, config, name)
	var entry *dockerRegistryLayer
	if cache != nil {
		cache.mu.Lock()
		var exists bool
		entry, exists = cache.artifacts[key]
		if !exists {
			entry = &dockerRegistryLayer{ready: make(chan struct{})}
			cache.artifacts[key] = entry
		}
		cache.mu.Unlock()
		if exists {
			select {
			case <-entry.ready:
			case <-ctx.Done():
				return ctx.Err()
			}
			if entry.err != nil {
				return entry.err
			}
			for _, r := range entry.records {
				var prov types.Provenance = e.metadataProvenance("config.json")
				if !config {
					prov = types.ArchiveProvenance{ArchivePath: dockerArchivePath(e.Image, base) + r.path, MemberPath: r.member}
				}
				if err := cache.repeated(r.id, r.size, prov); err != nil {
					return err
				}
			}
			if !config {
				cache.reusedLayers.Add(1)
			}
			return nil
		}
	}
	var records []registryZIPRecord
	err := func() error {
		if cache != nil {
			select {
			case cache.readers <- struct{}{}:
			case <-ctx.Done():
				return ctx.Err()
			}
			defer func() { <-cache.readers }()
		}
		if e.config.MaxFileSize > 0 && d.Size > e.config.MaxFileSize {
			e.config.countOversized()
			return nil
		}
		blob, err := src.Puller.Layer(ctx, src.Reference.Context().Digest(d.Digest.String()))
		if err != nil {
			return err
		}
		rc := newDockerRetryReader(ctx, blob.Compressed, e.ProgressFunc)
		defer rc.Close()
		content, ok, err := readTarFileContent(rc, d.Size, e.config.MaxFileSize)
		if err != nil {
			return err
		}
		if !ok {
			e.config.countOversized()
			return nil
		}
		visit := func(content []byte, id types.BlobID, prov types.Provenance) error {
			if err := callback(content, id, prov); err != nil {
				return err
			}
			r := registryZIPRecord{id: id, size: int64(len(content))}
			if archive, ok := prov.(types.ArchiveProvenance); ok {
				r.member = archive.MemberPath
				r.path = strings.Clone(strings.TrimPrefix(archive.ArchivePath, dockerArchivePath(e.Image, base)))
			}
			records = append(records, r)
			return nil
		}
		if config {
			return e.emitMetadata(ctx, content, "config.json", visit)
		}
		return e.emitArtifactBlob(ctx, content, base, d, visit)
	}()
	if cache != nil {
		if err == nil && cache.keep != nil {
			kept := make([]registryZIPRecord, 0)
			for _, r := range records {
				var keep bool
				keep, err = cache.keep(ctx, r.id)
				if err != nil {
					break
				}
				if keep {
					kept = append(kept, r)
				}
			}
			records = kept
		}
		entry.records, entry.err = records, err
		if dockerTransient(err) {
			// Let a later image try again.
			cache.mu.Lock()
			delete(cache.artifacts, key)
			cache.mu.Unlock()
		}
		close(entry.ready)
	}
	return err
}
