package enum

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/klauspost/compress/gzip"
	"golang.org/x/sync/errgroup"

	"github.com/praetorian-inc/titus/pkg/netpolicy"
	"github.com/praetorian-inc/titus/pkg/types"
)

// Registry retry policy. Tuned for transient 5xx / connection resets;
// permanent errors (4xx auth/not-found) are not retried by ggcr's transport.
const (
	registryRetrySteps     = 3
	registryRetryBaseDelay = time.Second
	registryRetryMaxDelay  = 30 * time.Second
	registryRetryFactor    = 2.0
	registryRetryJitter    = 0.1
)

// imageSource is the result of resolving an image reference. parallelLayers
// indicates whether layers can be read concurrently — false for docker-save
// tarballs where each layer.Uncompressed() linearly re-scans the whole tar.
type imageSource struct {
	Image          v1.Image
	ParallelLayers bool
	Schema1        bool
	// NoDiffIDs is set when the config does not list a diff ID for each layer.
	NoDiffIDs bool
	Artifact  *dockerArtifact
	Puller    *remote.Puller
	Reference name.Reference
	// Index is set when Image or Artifact was selected from a platform index.
	Index *dockerIndex
	// Digest is the manifest or index the reference points to.
	Digest v1.Hash
	// AllPlatforms counts the unselected platforms in dockerCompressedSize.
	AllPlatforms bool
}

// digestLayers reports whether layers are identified by their digest because
// their diff IDs are unknown.
func (src *imageSource) digestLayers() bool { return src.Schema1 || src.NoDiffIDs }

// DockerImageEnumerator enumerates scan blobs from a Docker / OCI image.
type DockerImageEnumerator struct {
	Image string

	// RegistryTLS selects HTTPS (true) or plain HTTP (false) for registry pulls.
	// Nil uses the registry client's automatic protocol selection.
	RegistryTLS *bool
	// RegistryImageLimit limits tagged images across registry ZIPs (0 = unlimited).
	RegistryImageLimit    int
	RegistryMaxImageBytes int64
	LayerState            *DockerLayerState

	// WarnFunc receives warnings about unavailable foreign layers in a registry
	// ZIP and unavailable platforms of a registry image.
	WarnFunc func(string, ...any)

	// ProgressFunc receives registry ZIP inventory and per-image progress.
	ProgressFunc func(string, ...any)

	layerCounts *dockerLayerCounts
	// incomplete is set when unavailable content was skipped, so that a later
	// incremental scan tries the image again.
	incomplete bool

	config   Config
	openFunc func(ctx context.Context, image string) (*imageSource, error)
}

// NewDockerImageEnumerator creates an enumerator for a Docker / OCI image
// reference. The reference may be a registry ref (alpine:latest,
// ghcr.io/foo/bar:v1), a docker-save tarball, an OCI image layout directory,
// or a Docker Distribution registry ZIP.
func NewDockerImageEnumerator(image string, config Config) *DockerImageEnumerator {
	if parsed, ok := ParseDockerImageReference(image); ok {
		image = parsed
	}
	return &DockerImageEnumerator{
		Image:  image,
		config: config,
	}
}

// child returns an enumerator for a manifest listed in the image's index.
func (e *DockerImageEnumerator) child(digest v1.Hash) *DockerImageEnumerator {
	image := NewDockerImageEnumerator(e.Image+"/manifests/"+digest.String(), e.config)
	image.ProgressFunc = e.ProgressFunc
	image.WarnFunc = e.WarnFunc
	image.LayerState = e.LayerState
	image.layerCounts = e.layerCounts
	return image
}

// Enumerate fetches the image (registry pull / local tarball / OCI layout),
// emits the manifest and config blobs as metadata, and scans every regular
// file in every layer. Files deleted by later layers are intentionally
// included because secrets can remain recoverable from image history.
func (e *DockerImageEnumerator) Enumerate(ctx context.Context, callback func(content []byte, blobID types.BlobID, prov types.Provenance) error) error {
	if err := e.normalizeImage(); err != nil {
		return err
	}
	openFn := e.openFunc
	if openFn == nil {
		if IsLocalDockerRegistryZIP(e.Image) {
			return e.EnumerateRegistryZIPs(ctx, []string{e.Image}, callback, nil)
		}
		openFn = e.openImage
	}
	src, err := openFn(ctx, e.Image)
	if err != nil {
		return err
	}
	return e.enumerateImage(ctx, src, callback)
}

func (e *DockerImageEnumerator) enumerateImage(ctx context.Context, src *imageSource, callback blobCallback) error {
	if err := e.scanPlatforms(ctx, src, callback, nil, 0); err != nil {
		return err
	}
	src, err := src.checkDiffIDs()
	if err != nil {
		return err
	}
	if src.Artifact != nil {
		return e.scanArtifact(ctx, src, callback, nil, 0)
	}
	if err := e.emitImageMetadata(ctx, src, callback); err != nil {
		return err
	}
	layers, err := src.Image.Layers()
	if err != nil {
		return fmt.Errorf("listing image layers: %w", err)
	}
	return e.scanLayers(ctx, layers, src.ParallelLayers, func(ctx context.Context, layer v1.Layer) error {
		return e.scanLayerStream(ctx, layer, src.digestLayers(), callback, src.Puller != nil)
	})
}

// normalizeImage trims whitespace and strips a docker:// prefix from
// e.Image. NewDockerImageEnumerator already does this, but Enumerate may
// run on a struct built directly (e.g. in tests), so we revalidate here.
func (e *DockerImageEnumerator) normalizeImage() error {
	image := strings.TrimSpace(e.Image)
	if image == "" {
		return fmt.Errorf("docker image is required")
	}
	if strings.HasPrefix(image, "docker://") {
		image = strings.TrimSpace(strings.TrimPrefix(image, "docker://"))
		if image == "" {
			return fmt.Errorf("docker image is required (empty after docker:// prefix)")
		}
	}
	e.Image = image
	return nil
}

func (e *DockerImageEnumerator) emitImageMetadata(ctx context.Context, src *imageSource, callback blobCallback) error {
	manifest, err := src.Image.RawManifest()
	if err != nil {
		return fmt.Errorf("reading image manifest: %w", err)
	}
	if err := e.emitMetadata(ctx, manifest, "manifest.json", callback); err != nil {
		return err
	}
	if src.Schema1 {
		return e.emitSchema1History(ctx, manifest, "", callback)
	}
	config, err := src.Image.RawConfigFile()
	if err != nil {
		return fmt.Errorf("reading image config: %w", err)
	}
	return e.emitMetadata(ctx, config, "config.json", callback)
}

func (e *DockerImageEnumerator) emitSchema1History(ctx context.Context, manifest []byte, dir string, callback blobCallback) error {
	history, err := dockerSchema1History(manifest)
	if err != nil {
		return err
	}
	for i, entry := range history {
		filename := "config.json"
		if i > 0 {
			filename = fmt.Sprintf("history/%d.json", i)
		}
		if err := e.emitMetadata(ctx, []byte(entry.V1Compatibility), path.Join(dir, filename), callback); err != nil {
			return err
		}
	}
	return nil
}

func (e *DockerImageEnumerator) scanLayers(ctx context.Context, layers []v1.Layer, parallel bool, scan func(context.Context, v1.Layer) error) error {
	if len(layers) == 0 {
		return nil
	}

	numReaders := e.config.NumReaders
	if numReaders <= 0 {
		numReaders = runtime.NumCPU()
	}
	if !parallel {
		// ggcr's tarball.Image re-scans the whole archive on every
		// layer.Uncompressed(); parallel readers thrash the same file.
		numReaders = 1
	}
	if numReaders > len(layers) {
		numReaders = len(layers)
	}

	// errgroup cancels its derived ctx on Wait() return; keep the parent
	// around so we can distinguish caller cancellation from clean finish.
	origCtx := ctx
	g, ctx := errgroup.WithContext(ctx)
	layersCh := make(chan v1.Layer, numReaders*2)

	g.Go(func() error {
		defer close(layersCh)
		for _, layer := range layers {
			select {
			case layersCh <- layer:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	})

	for i := 0; i < numReaders; i++ {
		g.Go(func() error {
			for layer := range layersCh {
				if err := scan(ctx, layer); err != nil {
					return err
				}
			}
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return err
	}
	if origCtx.Err() != nil {
		return origCtx.Err()
	}
	return nil
}

func (e *DockerImageEnumerator) scanLayer(ctx context.Context, layer v1.Layer, compressedDigest bool, callback blobCallback) error {
	return e.scanLayerStream(ctx, layer, compressedDigest, callback, false)
}

func (e *DockerImageEnumerator) scanLayerStream(ctx context.Context, layer v1.Layer, compressedDigest bool, callback blobCallback, retry bool) error {
	if e.LayerState == nil && e.layerCounts == nil {
		return e.readLayerStream(ctx, layer, compressedDigest, callback, retry)
	}
	digest, err := layer.Digest()
	if err != nil {
		return err
	}
	skipped := true
	err = e.scanTrackedLayer(ctx, digest.String(), func() error {
		skipped = false
		return e.readLayerStream(ctx, layer, compressedDigest, callback, retry)
	})
	if err != nil || !skipped {
		return err
	}
	return e.linkLayer(ctx, layer, compressedDigest)
}

func (e *DockerImageEnumerator) readLayerStream(ctx context.Context, layer v1.Layer, compressedDigest bool, callback blobCallback, retry bool) error {
	layerID := layer.DiffID
	if compressedDigest {
		// Registry archives, schema 1, and images without diff IDs identify
		// layers by this digest.
		layerID = layer.Digest
	}
	digest, err := layerID()
	if err != nil {
		return fmt.Errorf("reading layer ID: %w", err)
	}
	layerName := digest.String()

	var rc io.ReadCloser
	if retry {
		var report func(string, ...any)
		if e.ProgressFunc != nil {
			report = func(format string, args ...any) {
				e.ProgressFunc("Layer %s: %s", layerName, fmt.Sprintf(format, args...))
			}
		}
		rc = newDockerRetryReader(ctx, func() (io.ReadCloser, error) { return openDockerLayer(layer) }, report)
	} else {
		rc, err = layer.Uncompressed()
	}
	if err != nil {
		return fmt.Errorf("opening layer %s: %w", layerName, err)
	}
	scanErr := e.processLayer(ctx, layerName, rc, callback)
	closeErr := rc.Close()
	if scanErr != nil {
		return scanErr
	}
	if closeErr != nil {
		return fmt.Errorf("closing layer %s: %w", layerName, closeErr)
	}
	return nil
}

// openImage resolves the image source: a path on disk is loaded as a
// docker-save tarball (file) or OCI image layout (directory); anything else
// is parsed as a registry reference and pulled via the OCI distribution API.
// No docker daemon or `docker` binary is required.
func (e *DockerImageEnumerator) openImage(ctx context.Context, image string) (*imageSource, error) {
	target := strings.TrimSpace(image)
	if info, err := os.Stat(target); err == nil {
		if info.IsDir() {
			img, err := openOCILayout(target)
			if err != nil {
				return nil, err
			}
			return &imageSource{Image: img, ParallelLayers: true}, nil
		}
		img, err := openTarball(target)
		if err != nil {
			return nil, err
		}
		return &imageSource{Image: img, ParallelLayers: false}, nil
	} else if !errors.Is(err, os.ErrNotExist) && !isInvalidDockerPath(err) {
		return nil, fmt.Errorf("inspecting image source %q: %w", target, err)
	}

	ref, err := name.ParseReference(target, dockerNameOptions(e.RegistryTLS)...)
	if err != nil {
		return nil, fmt.Errorf("parsing image reference %q: %w", target, err)
	}
	puller, err := newDockerPuller(ref.Context().Registry, e.RegistryTLS, e.warn)
	if err != nil {
		return nil, err
	}
	return pullDockerImage(ctx, puller, ref)
}

func dockerNameOptions(tls *bool) []name.Option {
	if tls != nil && !*tls {
		return []name.Option{name.Insecure}
	}
	return nil
}

func newDockerPuller(registry name.Registry, tls *bool, warn func(string, ...any)) (*remote.Puller, error) {
	if err := netpolicy.Require("Docker registry access"); err != nil {
		return nil, err
	}
	limiter := &dockerRateLimitTransport{next: artifactAcceptTransport{next: newDockerDownloadTransport(remote.DefaultTransport)}, warn: warn}
	opts := []remote.Option{
		remote.WithTransport(limiter),
		remote.WithAuthFromKeychain(authn.DefaultKeychain),
		remote.WithUserAgent(userAgent()),
		remote.WithRetryBackoff(remote.Backoff{
			Duration: registryRetryBaseDelay,
			Factor:   registryRetryFactor,
			Jitter:   registryRetryJitter,
			Steps:    registryRetrySteps,
			Cap:      registryRetryMaxDelay,
		}),
	}
	if tls != nil {
		scheme := "https"
		if !*tls {
			scheme = "http"
		}
		limiter.next = registrySchemeTransport{
			scheme:   scheme,
			registry: registry.RegistryStr(),
			next:     limiter.next,
		}
	}
	return remote.NewPuller(opts...)
}

type registrySchemeTransport struct {
	scheme   string
	registry string
	next     http.RoundTripper
}

func (t registrySchemeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// The registry client probes HTTPS first even with name.Insecure and
	// allows HTTP fallback for some hosts. Enforce the explicit choice here.
	// HTTP registries can still use HTTPS auth or storage on other hosts.
	if (t.scheme == "https" || strings.EqualFold(req.URL.Host, t.registry)) && req.URL.Scheme != t.scheme {
		return nil, fmt.Errorf("Docker registry connection set to %s, refusing %s request", t.scheme, req.URL.Scheme)
	}
	return t.next.RoundTrip(req)
}

// userAgent identifies titus to registries. Anonymous default-UA pulls are
// rate-limited more aggressively (notably by Docker Hub).
func userAgent() string {
	version := "dev"
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		version = info.Main.Version
	}
	return "titus/" + version
}

func openTarball(path string) (v1.Image, error) {
	img, err := tarball.ImageFromPath(path, nil)
	if err != nil {
		return nil, fmt.Errorf("opening docker tarball %s: %w", path, err)
	}
	return img, nil
}

func openOCILayout(dir string) (v1.Image, error) {
	ii, err := layout.ImageIndexFromPath(dir)
	if err != nil {
		return nil, fmt.Errorf("opening OCI layout %s: %w", dir, err)
	}
	m, err := ii.IndexManifest()
	if err != nil {
		return nil, fmt.Errorf("reading OCI manifest %s: %w", dir, err)
	}
	if len(m.Manifests) == 0 {
		return nil, fmt.Errorf("OCI layout %s has no manifests", dir)
	}
	img, err := ii.Image(m.Manifests[0].Digest)
	if err != nil {
		return nil, fmt.Errorf("loading image from OCI layout %s: %w", dir, err)
	}
	return img, nil
}

func (e *DockerImageEnumerator) processLayer(ctx context.Context, layerName string, r io.Reader, callback func(content []byte, blobID types.BlobID, prov types.Provenance) error) error {
	reader := bufio.NewReader(r)
	prefix, _ := reader.Peek(512)
	if bytes.HasPrefix(prefix, []byte{0x1f, 0x8b, 8}) {
		// Some images were published with layers that are gzipped twice.
		inner, err := gzip.NewReader(reader)
		if err != nil {
			return fmt.Errorf("reading docker layer %s: %w", layerName, err)
		}
		defer func() { _ = inner.Close() }()
		reader = bufio.NewReader(inner)
		prefix, _ = reader.Peek(512)
	}
	prefix = bytes.Clone(prefix)
	tr := tar.NewReader(reader)
	firstHeader := true
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			// Some legacy attestations even label JSON as a filesystem layer.
			// Recover only complete JSON at the first header, never a damaged
			// archive after files have already been visited.
			trimmed := bytes.TrimSpace(prefix)
			if firstHeader && (errors.Is(err, tar.ErrHeader) || errors.Is(err, io.ErrUnexpectedEOF)) && len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
				payload := io.MultiReader(bytes.NewReader(prefix), reader)
				limit := e.config.MaxFileSize
				if limit <= 0 {
					limit = maxRegistryZIPMetadata
				}
				content, readErr := io.ReadAll(io.LimitReader(payload, limit+1))
				if readErr != nil {
					return fmt.Errorf("reading layer payload %s: %w", layerName, readErr)
				}
				if int64(len(content)) <= limit && json.Valid(content) {
					return e.emitLayerFile(ctx, content, layerName, "payload.json", callback)
				}
			}
			return fmt.Errorf("reading docker layer %s: %w", layerName, err)
		}
		firstHeader = false
		if !isRegularTarFile(hdr) {
			continue
		}

		memberPath := cleanImagePath(hdr.Name)
		if memberPath == "." || isDockerWhiteout(memberPath) {
			continue
		}

		content, ok, err := readTarFileContent(tr, hdr.Size, e.config.MaxFileSize)
		if err != nil {
			return fmt.Errorf("reading docker layer file %s: %w", memberPath, err)
		}
		if !ok {
			e.config.countOversized()
			continue
		}

		if err := e.emitLayerFile(ctx, content, layerName, memberPath, callback); err != nil {
			return err
		}
	}
}

func (e *DockerImageEnumerator) emitMetadata(ctx context.Context, content []byte, filename string, callback func(content []byte, blobID types.BlobID, prov types.Provenance) error) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	content, isText := textContent(content)
	if !isText {
		return nil
	}

	blobID := types.ComputeBlobID(content)
	return callback(content, blobID, e.metadataProvenance(filename))
}

func (e *DockerImageEnumerator) metadataProvenance(filename string) types.ExtendedProvenance {
	return types.ExtendedProvenance{
		Payload: map[string]interface{}{
			"source": "docker",
			"image":  e.Image,
			"type":   "metadata",
			"path":   dockerArchivePath(e.Image, filename),
		},
	}
}

func (e *DockerImageEnumerator) emitLayerFile(ctx context.Context, content []byte, layerName, memberPath string, callback func(content []byte, blobID types.BlobID, prov types.Provenance) error) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	layerArchivePath := dockerArchivePath(e.Image, layerName)

	ext := getExtension(memberPath)
	content, isText := textContentForExtraction(content, ext, e.config.ExtractLimits)
	if !isText {
		if !shouldExtract(e.config, ext, content) {
			return nil
		}
		extracted, err := ExtractText(memberPath, content, e.config.ExtractLimits)
		if err != nil || len(extracted) == 0 {
			return nil
		}
		nestedArchivePath := layerArchivePath + ":" + memberPath
		for _, ec := range extracted {
			blobID := types.ComputeBlobID(ec.Content)
			prov := types.ArchiveProvenance{
				ArchivePath: nestedArchivePath,
				MemberPath:  ec.Name,
			}
			if err := callback(ec.Content, blobID, prov); err != nil {
				return err
			}
		}
		return nil
	}

	blobID := types.ComputeBlobID(content)
	prov := types.ArchiveProvenance{
		ArchivePath: layerArchivePath,
		MemberPath:  memberPath,
	}
	return callback(content, blobID, prov)
}

func readTarFileContent(r io.Reader, size, maxSize int64) ([]byte, bool, error) {
	if maxSize > 0 && size > maxSize {
		return nil, false, nil
	}
	// Reserve the declared size, within reason in case the header is wrong.
	var buffer bytes.Buffer
	buffer.Grow(int(min(max(size, 0), 16<<20)) + bytes.MinRead)
	if _, err := buffer.ReadFrom(r); err != nil {
		return nil, false, err
	}
	content := buffer.Bytes()
	if maxSize > 0 && int64(len(content)) > maxSize {
		return nil, false, nil
	}
	return content, true, nil
}

func isRegularTarFile(hdr *tar.Header) bool {
	return hdr.Typeflag == tar.TypeReg
}

func isDockerWhiteout(memberPath string) bool {
	for _, part := range strings.Split(memberPath, "/") {
		if strings.HasPrefix(part, ".wh.") {
			return true
		}
	}
	return false
}

func cleanImagePath(name string) string {
	cleaned := path.Clean(strings.TrimPrefix(name, "/"))
	if cleaned == "." {
		return "."
	}
	return strings.TrimPrefix(cleaned, "./")
}

func dockerArchivePath(image, memberPath string) string {
	return "docker://" + strings.TrimPrefix(image, "docker://") + "/" + memberPath
}

// ParseDockerImageReference parses docker://image[:tag] targets.
func ParseDockerImageReference(raw string) (image string, ok bool) {
	if !strings.HasPrefix(raw, "docker://") {
		return "", false
	}
	image = strings.TrimSpace(strings.TrimPrefix(raw, "docker://"))
	if image == "" {
		return "", false
	}
	return image, true
}
