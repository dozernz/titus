package enum

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	registrytypes "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/praetorian-inc/titus/pkg/types"
	"golang.org/x/sync/errgroup"
)

var (
	errDockerTagMissing     = errors.New("registry tag manifest is unavailable")
	dockerRepositoryPattern = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$`)
	dockerTagPattern        = regexp.MustCompile(`^\w[\w.-]{0,127}$`)
)

// DockerRegistryEnumerator lists or scans images in a registry.
type DockerRegistryEnumerator struct {
	// ScanAllTags scans every tag when the target is a registry or namespace.
	ScanAllTags bool

	// ProgressFunc receives repository, tag, and image enumeration progress.
	ProgressFunc func(string, ...any)
	// WarnFunc receives registry scan diagnostics.
	WarnFunc func(string, ...any)
	// ImageWorkers bounds concurrent images in a registry-wide all-tags scan
	// (zero uses the CPU count). Layer readers are shared across those images.
	ImageWorkers int
	// ImageLimit caps tagged images selected in repository/tag name order.
	// Zero scans every tag. The limit applies before scheduling image workers.
	ImageLimit int
	// MaxImageBytes limits compressed config/layer bytes per selected tag.
	// Zero is unlimited. Size is checked before config/layer bodies are read.
	MaxImageBytes int64
	LayerState    *DockerLayerState
	// KeepLayerBlob optionally omits clean files from shared-layer replay after
	// their first scan. It must wait for any queued matching work to finish.
	KeepLayerBlob func(context.Context, types.BlobID) (bool, error)
	progressMu    sync.Mutex
	layerCounts   *dockerLayerCounts
	checkTags     bool        // look for unchanged images before fetching them
	headFailed    atomic.Bool // the registry does not support those checks
	recent        *dockerRecentImages

	puller       *remote.Puller
	registry     name.Registry
	repository   *name.Repository
	hubNamespace string
	config       Config
}

// NewDockerRegistryEnumerator takes a repository reference in single-repository
// mode, or a registry host with an optional port in registry-wide mode. Docker Hub
// registry-wide operations take docker.io/<namespace>.
func NewDockerRegistryEnumerator(target string, singleRepository bool, tls *bool, config Config) (*DockerRegistryEnumerator, error) {
	target = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(target), "docker://"))
	e := &DockerRegistryEnumerator{config: config}
	opts := dockerNameOptions(tls)
	if singleRepository {
		ref, err := name.ParseReference(target, opts...)
		if err != nil {
			return nil, fmt.Errorf("parsing Docker repository %q: %w", target, err)
		}
		repo := ref.Context()
		e.repository = &repo
		e.registry = repo.Registry
	} else {
		host, namespace, _ := strings.Cut(strings.TrimRight(target, "/"), "/")
		if host == "" || (namespace != "" && !isDockerHub(host)) {
			return nil, fmt.Errorf("expected a Docker registry host with optional port, or docker.io/<namespace>, got %q", target)
		}
		if isDockerHub(host) {
			if strings.Contains(namespace, "/") || !dockerRepositoryPattern.MatchString(namespace) {
				return nil, fmt.Errorf("Docker Hub requires a namespace for registry-wide operations, for example docker.io/library")
			}
			if tls != nil && !*tls {
				return nil, fmt.Errorf("Docker Hub requires HTTPS")
			}
			host = name.DefaultRegistry
			e.hubNamespace = namespace
		}
		reg, err := name.NewRegistry(host, opts...)
		if err != nil {
			return nil, fmt.Errorf("parsing Docker registry %q: %w", host, err)
		}
		e.registry = reg
	}
	var err error
	e.puller, err = newDockerPuller(e.registry, tls, e.warn)
	if err != nil {
		return nil, err
	}
	return e, nil
}

// ListRepositories returns the selected repository or the registry's repositories in name order.
func (e *DockerRegistryEnumerator) ListRepositories(ctx context.Context) ([]name.Repository, error) {
	if e.repository != nil {
		return []name.Repository{*e.repository}, nil
	}
	var names []string
	if e.hubNamespace != "" {
		entries, err := dockerHubEntries(ctx, e.hubNamespace, "")
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			names = append(names, e.hubNamespace+"/"+entry.Name)
		}
	} else {
		var err error
		names, err = e.puller.Catalog(ctx, e.registry)
		if err != nil {
			return nil, fmt.Errorf("listing Docker repositories on %s: %w", e.registry, err)
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	repositories := make([]name.Repository, 0, len(names))
	for _, repo := range names {
		if !dockerRepositoryPattern.MatchString(repo) {
			return nil, fmt.Errorf("registry %s returned an invalid repository name %q", e.registry, repo)
		}
		repositories = append(repositories, e.registry.Repo(repo))
	}
	return repositories, nil
}

func (e *DockerRegistryEnumerator) Enumerate(ctx context.Context, callback blobCallback) error {
	return e.EnumerateWithDuplicates(ctx, callback, nil)
}

// EnumerateWithDuplicates reuses layers across the images of the scan.
// repeated records additional image locations without requesting content again.
// Like registry ZIP scans, reuse retains file IDs and locations, not file bytes.
func (e *DockerRegistryEnumerator) EnumerateWithDuplicates(ctx context.Context, callback blobCallback, repeated func(types.BlobID, int64, types.Provenance) error) error {
	var cache *dockerRegistryLayerCache
	e.layerCounts = new(dockerLayerCounts)
	// Remote images hold the context they were opened with, so start afresh.
	e.recent = new(dockerRecentImages)
	var err error
	e.checkTags, err = e.LayerState.scanned(ctx, dockerManifestsKey)
	if err != nil {
		return err
	}
	if repeated != nil {
		cache = newDockerRegistryLayerCache(e.config, repeated, e.KeepLayerBlob)
	}
	reportLayers := func() {
		if cache != nil {
			e.progress("%s", e.layerCounts.summary(cache.reusedLayers.Load()))
		}
	}
	e.progress("Listing repositories on %s", e.registry.Name())
	repositories, err := e.ListRepositories(ctx)
	if err != nil {
		return err
	}
	allTags := e.repository != nil || e.ScanAllTags
	e.progress("Found %d repositories", len(repositories))
	listTags := func(i int, repo name.Repository) ([]DockerTag, error) {
		e.progress("Repository %d/%d %s: listing tags", i+1, len(repositories), repo.Name())
		tags, err := e.tags(ctx, repo, !allTags)
		if err != nil {
			return nil, err
		}
		e.progress("Repository %d/%d %s: found %d tags", i+1, len(repositories), repo.Name(), len(tags))
		return tags, nil
	}
	// Inventory all tags once so the overall denominator stays fixed while
	// scanning. Other modes continue listing tags as each repository is read.
	var repositoryTags [][]DockerTag
	var totalImages int
	if e.ScanAllTags {
		repositoryTags, err = e.inventoryTags(ctx, repositories)
		if err != nil {
			return err
		}
		for _, tags := range repositoryTags {
			totalImages += len(tags)
		}
		if e.ImageLimit > 0 && totalImages > e.ImageLimit {
			e.progress("Limiting scan to %d of %d tagged images", e.ImageLimit, totalImages)
			remaining := e.ImageLimit
			for i, tags := range repositoryTags {
				if len(tags) >= remaining {
					repositoryTags[i] = tags[:remaining]
					repositoryTags = repositoryTags[:i+1]
					repositories = repositories[:i+1]
					break
				}
				remaining -= len(tags)
			}
			totalImages = e.ImageLimit
		}
		e.progress("0/%d images processed", totalImages)
		if err := e.scanAllImages(ctx, repositories, repositoryTags, totalImages, callback, cache); err != nil {
			return err
		}
		reportLayers()
		return nil
	}
	missingTags, rateLimited := 0, 0
	if !allTags {
		e.progress("%d/%d repositories processed", 0, len(repositories))
	}
	for i, repo := range repositories {
		tags, err := listTags(i, repo)
		if errors.Is(err, errDockerRateLimited) {
			e.warn("Skipping repository %s: %v", repo.Name(), err)
			e.progress("Finished reading repository %d/%d %s", i+1, len(repositories), repo.Name())
			continue
		}
		if err != nil {
			return err
		}
		if allTags {
			e.progress("%d/%d images processed", 0, len(tags))
			for j, tag := range tags {
				ref := repo.Tag(tag.Name)
				e.progress("Tag %d/%d %s: fetching image metadata", j+1, len(tags), ref.Name())
				unchanged, err := e.unchanged(ctx, ref)
				if unchanged {
					e.progress("%d/%d images processed", j+1, len(tags))
					continue
				}
				var src *imageSource
				if err == nil {
					src, err = e.pullTag(ctx, ref)
				}
				if errors.Is(err, errDockerTagMissing) {
					missingTags++
					e.warn("Skipping unavailable tag %s: %v", ref.Name(), err)
					e.progress("%d/%d images processed", j+1, len(tags))
					continue
				}
				if err == nil {
					err = e.scanImageWithCache(ctx, ref, src, callback, cache)
				}
				if errors.Is(err, errDockerRateLimited) {
					rateLimited++
					e.warn("Skipping image %s: %v", ref.Name(), err)
					e.progress("%d/%d images processed", j+1, len(tags))
					continue
				}
				if err != nil {
					return err
				}
				e.progress("Finished reading tag %d/%d %s", j+1, len(tags), ref.Name())
			}
		} else if len(tags) > 0 {
			err := e.scanNewestTag(ctx, repo, tags, callback, cache)
			if errors.Is(err, errDockerRateLimited) {
				rateLimited++
				e.warn("Skipping image in %s: %v", repo.Name(), err)
			} else if err != nil {
				return err
			}
		}
		e.progress("Finished reading repository %d/%d %s", i+1, len(repositories), repo.Name())
	}
	if missingTags > 0 {
		e.warn("Skipped %d unavailable tag manifests", missingTags)
	}
	e.warnRateLimited(rateLimited)
	reportLayers()
	return nil
}

func (e *DockerRegistryEnumerator) scanAllImages(ctx context.Context, repositories []name.Repository, tags [][]DockerTag, total int, callback blobCallback, cache *dockerRegistryLayerCache) error {
	workers := e.ImageWorkers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	g, scanCtx := errgroup.WithContext(ctx)
	g.SetLimit(workers)
	var mu sync.Mutex
	processed := 0
	missingTags := 0
	oversized := 0
	rateLimited := 0
	unchangedImages := 0
	completed := make([]int, len(repositories))
	for i, repo := range repositories {
		if len(tags[i]) == 0 {
			e.progress("Finished reading repository %d/%d %s", i+1, len(repositories), repo.Name())
		}
		for j, tag := range tags[i] {
			if scanCtx.Err() != nil {
				break
			}
			g.Go(func() error {
				if err := scanCtx.Err(); err != nil {
					return err
				}
				ref := repo.Tag(tag.Name)
				e.progress("Tag %d/%d %s: fetching image metadata", j+1, len(tags[i]), ref.Name())
				unchanged, err := e.unchanged(scanCtx, ref)
				var src *imageSource
				if err == nil && !unchanged {
					src, err = e.pullTag(scanCtx, ref)
				}
				missing := errors.Is(err, errDockerTagMissing)
				limited := errors.Is(err, errDockerRateLimited)
				if err != nil && !missing && !limited {
					return err
				}
				tooLarge := false
				if err == nil && !unchanged && e.MaxImageBytes > 0 {
					src.AllPlatforms = e.config.DockerAllPlatforms
					var size int64
					size, err = dockerCompressedSize(scanCtx, src)
					limited = errors.Is(err, errDockerRateLimited)
					if err != nil && !limited {
						return fmt.Errorf("checking compressed size of %s: %w", ref.Name(), err)
					}
					tooLarge = err == nil && size > e.MaxImageBytes
					if tooLarge {
						e.progress("Skipping oversized image %s: %.2f MB compressed exceeds %.2f MB limit", ref.Name(), float64(size)/1e6, float64(e.MaxImageBytes)/1e6)
					}
				}
				if missing {
					e.warn("Skipping unavailable tag %s: %v", ref.Name(), err)
				} else if !tooLarge && !limited && !unchanged {
					err = e.scanImageWithCache(scanCtx, ref, src, callback, cache)
					limited = errors.Is(err, errDockerRateLimited)
					if err != nil && !limited {
						return err
					}
				}
				if limited {
					e.warn("Skipping image %s: %v", ref.Name(), err)
				}
				mu.Lock()
				defer mu.Unlock()
				processed++
				completed[i]++
				if missing {
					missingTags++
					e.progress("Skipped unavailable tag %d/%d %s", j+1, len(tags[i]), ref.Name())
				} else if limited {
					rateLimited++
				} else if unchanged {
					unchangedImages++
				} else if tooLarge {
					oversized++
				} else {
					e.progress("Finished reading tag %d/%d %s", j+1, len(tags[i]), ref.Name())
				}
				e.progress("%d/%d images processed", processed, total)
				if completed[i] == len(tags[i]) {
					e.progress("Finished reading repository %d/%d %s", i+1, len(repositories), repo.Name())
				}
				return nil
			})
		}
	}
	if err := g.Wait(); err != nil {
		return err
	}
	scanned := processed - missingTags - oversized - rateLimited - unchangedImages
	if missingTags > 0 {
		e.warn("Scanned %d images; skipped %d unavailable tag manifests", scanned, missingTags)
	}
	e.warnRateLimited(rateLimited)
	if oversized > 0 {
		e.progress("Scanned %d images; skipped %d oversized images", scanned, oversized)
	}
	return ctx.Err()
}

func (e *DockerRegistryEnumerator) warnRateLimited(images int) {
	if images > 0 {
		e.warn("Skipped %d images because of registry rate limits; rerun with --incremental to scan them", images)
	}
}

func (e *DockerRegistryEnumerator) warn(format string, args ...any) {
	e.progressMu.Lock()
	defer e.progressMu.Unlock()
	if e.WarnFunc != nil {
		e.WarnFunc(format, args...)
	} else if e.ProgressFunc != nil {
		e.ProgressFunc(format, args...)
	}
}

// Repository pagination remains sequential, but independent repositories can
// list their tags concurrently. Keep results in repository order for scanning.
const dockerTagInventoryWorkers = 32

// dockerTagMetadataWorkers bounds the manifest requests that enrich a listing.
const dockerTagMetadataWorkers = 8

func (e *DockerRegistryEnumerator) inventoryTags(ctx context.Context, repositories []name.Repository) ([][]DockerTag, error) {
	return e.inventoryTagsWithMetadata(ctx, repositories, false)
}

func (e *DockerRegistryEnumerator) inventoryTagsWithMetadata(ctx context.Context, repositories []name.Repository, preferHubMetadata bool) ([][]DockerTag, error) {
	tags := make([][]DockerTag, len(repositories))
	g, inventoryCtx := errgroup.WithContext(ctx)
	g.SetLimit(dockerTagInventoryWorkers)
	var mu sync.Mutex
	completed := 0
	for i, repo := range repositories {
		g.Go(func() error {
			if err := inventoryCtx.Err(); err != nil {
				return err
			}
			mu.Lock()
			e.progress("Repository %d/%d %s: listing tags", i+1, len(repositories), repo.Name())
			mu.Unlock()
			entries, err := e.tags(inventoryCtx, repo, preferHubMetadata)
			if errors.Is(err, errDockerRateLimited) && !preferHubMetadata {
				e.warn("Skipping repository %s: %v", repo.Name(), err)
				err = nil
			}
			if err != nil {
				return err
			}
			tags[i] = entries
			mu.Lock()
			completed++
			e.progress("Repository %d/%d %s: found %d tags", i+1, len(repositories), repo.Name(), len(entries))
			e.progress("Listed tags for %d/%d repositories", completed, len(repositories))
			mu.Unlock()
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return tags, nil
}

func (e *DockerRegistryEnumerator) progress(format string, args ...any) {
	e.progressMu.Lock()
	defer e.progressMu.Unlock()
	if e.ProgressFunc != nil {
		e.ProgressFunc(format, args...)
	}
}

// DockerTag contains a tag name and its creation or last update timestamp.
// A zero timestamp means the image supplies no date.
type DockerTag struct {
	Name           string    `json:"name"`
	Timestamp      time.Time `json:"last_updated"`
	CompressedSize *int64    `json:"compressed_size,omitempty"`
}

// ListTags returns repository tags in descending timestamp order.
// Tags with equal or missing timestamps are ordered by name.
func (e *DockerRegistryEnumerator) ListTags(ctx context.Context, repo name.Repository) ([]DockerTag, error) {
	tags, err := e.tags(ctx, repo, true)
	if err != nil {
		return nil, err
	}
	for i := range tags {
		if tags[i].Timestamp.IsZero() {
			_, timestamp, err := e.datedImage(ctx, repo.Tag(tags[i].Name))
			if err != nil {
				return nil, err
			}
			tags[i].Timestamp = timestamp
		}
	}
	slices.SortStableFunc(tags, func(a, b DockerTag) int {
		return b.Timestamp.Compare(a.Timestamp)
	})
	return tags, nil
}

func (e *DockerRegistryEnumerator) tags(ctx context.Context, repo name.Repository, preferHubMetadata bool) ([]DockerTag, error) {
	var entries []DockerTag
	if preferHubMetadata && isDockerHub(repo.RegistryStr()) {
		if repo.Scheme() == "http" {
			return nil, fmt.Errorf("Docker Hub requires HTTPS")
		}
		namespace, repository, ok := strings.Cut(repo.RepositoryStr(), "/")
		if !ok || strings.Contains(repository, "/") {
			return nil, fmt.Errorf("expected a Docker Hub namespace and repository, got %s", repo)
		}
		var err error
		entries, err = dockerHubEntries(ctx, namespace, repository)
		if err != nil {
			return nil, err
		}
	} else {
		tags, err := e.puller.List(ctx, repo)
		if err != nil {
			return nil, fmt.Errorf("listing tags for %s: %w", repo, err)
		}
		for _, tag := range tags {
			entries = append(entries, DockerTag{Name: tag})
		}
	}
	slices.SortFunc(entries, func(a, b DockerTag) int {
		if order := strings.Compare(a.Name, b.Name); order != 0 {
			return order
		}
		return b.Timestamp.Compare(a.Timestamp)
	})
	entries = slices.CompactFunc(entries, func(a, b DockerTag) bool { return a.Name == b.Name })
	for _, tag := range entries {
		if !dockerTagPattern.MatchString(tag.Name) {
			return nil, fmt.Errorf("registry returned an invalid tag %q for %s", tag.Name, repo)
		}
	}
	return entries, nil
}

func (e *DockerRegistryEnumerator) scanNewestTag(ctx context.Context, repo name.Repository, tags []DockerTag, callback blobCallback, cache *dockerRegistryLayerCache) error {
	var best DockerTag
	var bestImage *imageSource
	candidates := make([]DockerTag, 0, len(tags))
	for i, tag := range tags {
		ref := repo.Tag(tag.Name)
		e.progress("Checking tag %d/%d %s for newest image", i+1, len(tags), ref.Name())
		var src *imageSource
		if tag.Timestamp.IsZero() {
			var err error
			src, tag.Timestamp, err = e.datedImage(ctx, ref)
			if err != nil {
				if errors.Is(err, errDockerTagMissing) {
					e.warn("Skipping unavailable tag %s: %v", ref.Name(), err)
					continue
				}
				return err
			}
		}
		candidates = append(candidates, tag)
		if best.Name == "" || tag.Timestamp.After(best.Timestamp) || (tag.Timestamp.Equal(best.Timestamp) && tag.Name == "latest") {
			best, bestImage = tag, src
		}
	}
	// Rank once, then try surviving tags iteratively. Hub timestamps can select
	// a deleted tag without fetching its manifest during the ranking pass.
	slices.SortFunc(candidates, func(a, b DockerTag) int {
		if order := b.Timestamp.Compare(a.Timestamp); order != 0 {
			return order
		}
		if a.Name == b.Name {
			return 0
		}
		if a.Name == "latest" {
			return -1
		}
		if b.Name == "latest" {
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	for _, tag := range candidates {
		ref := repo.Tag(tag.Name)
		src := bestImage
		if tag.Name != best.Name {
			src = nil
		}
		if src == nil {
			var err error
			src, err = pullDockerImage(ctx, e.puller, ref)
			if err != nil {
				if errors.Is(err, errDockerTagMissing) {
					e.warn("Skipping unavailable tag %s: %v", ref.Name(), err)
					continue
				}
				return err
			}
		}
		e.progress("Selected newest tag %s", ref.Name())
		return e.scanImageWithCache(ctx, ref, src, callback, cache)
	}
	return nil
}

func (e *DockerRegistryEnumerator) datedImage(ctx context.Context, ref name.Tag) (*imageSource, time.Time, error) {
	desc, err := e.puller.Get(ctx, ref)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("fetching manifest for %s: %w", ref, dockerTagManifestError(ref, err))
	}
	src, err := dockerDescriptorImage(desc)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("opening image %s: %w", ref, err)
	}
	src.Puller, src.Reference, src.Digest = e.puller, ref, desc.Digest
	timestamp, err := dockerTagCreated(src, desc.Manifest)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("reading creation date for %s: %w", ref, err)
	}
	return src, timestamp, nil
}

func (e *DockerRegistryEnumerator) scanImageWithCache(ctx context.Context, ref name.Tag, src *imageSource, callback blobCallback, cache *dockerRegistryLayerCache) error {
	e.progress("Reading image %s: metadata and layer contents", ref.Name())
	image := NewDockerImageEnumerator(ref.Name(), e.config)
	image.ProgressFunc = e.progress
	image.WarnFunc = e.warn
	image.LayerState = e.LayerState
	image.layerCounts = e.layerCounts
	var err error
	if cache == nil {
		err = image.enumerateImage(ctx, src, callback)
	} else {
		err = cache.scanImage(ctx, image, src, callback)
	}
	if err != nil {
		return fmt.Errorf("scanning Docker image %s: %w", ref, err)
	}
	if !image.incomplete && src.Digest != (v1.Hash{}) {
		for _, key := range []string{dockerManifestsKey, dockerManifestKey(src.Digest, e.config.DockerAllPlatforms)} {
			if err := e.LayerState.complete(ctx, key); err != nil {
				return err
			}
		}
	}
	e.progress("Finished reading image %s", ref.Name())
	return nil
}

// unchanged reports whether an earlier scan covered everything ref points to.
// A HEAD request returns the manifest digest, which identifies the config,
// layers, and platforms as well.
func (e *DockerRegistryEnumerator) unchanged(ctx context.Context, ref name.Tag) (bool, error) {
	if !e.checkTags || e.headFailed.Load() {
		return false, nil
	}
	desc, err := e.puller.Head(ctx, ref)
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, errDockerRateLimited) || errors.Is(err, errDockerRateLimitQuit) {
			return false, fmt.Errorf("checking %s: %w", ref, err)
		}
		if !dockerNotFound(err) {
			// HEAD or its digest header is unsupported. Fetch manifests instead.
			e.headFailed.Store(true)
		}
		return false, nil
	}
	done, err := e.LayerState.scanned(ctx, dockerManifestKey(desc.Digest, e.config.DockerAllPlatforms))
	if done {
		e.layerCounts.images.Add(1)
	}
	return done, err
}

// pullTag is pullDockerImage, reusing the config of a recently read image when
// several tags point to the same manifest.
func (e *DockerRegistryEnumerator) pullTag(ctx context.Context, ref name.Tag) (*imageSource, error) {
	src, err := pullDockerImage(ctx, e.puller, ref)
	if err == nil && src.Image != nil {
		src.Image = e.recent.share(src.Digest, src.Image)
	}
	return src, err
}

// dockerRecentImages remembers a bounded number of images by manifest digest.
// Images fetch their config once and then keep it.
type dockerRecentImages struct {
	mu     sync.Mutex
	images map[v1.Hash]v1.Image
	order  []v1.Hash
}

const maxDockerRecentImages = 256

func (r *dockerRecentImages) share(digest v1.Hash, image v1.Image) v1.Image {
	r.mu.Lock()
	defer r.mu.Unlock()
	if known, ok := r.images[digest]; ok {
		return known
	}
	if r.images == nil {
		r.images = make(map[v1.Hash]v1.Image)
	}
	if len(r.order) >= maxDockerRecentImages {
		delete(r.images, r.order[0])
		r.order = r.order[1:]
	}
	r.images[digest] = image
	r.order = append(r.order, digest)
	return image
}

func pullDockerImage(ctx context.Context, puller *remote.Puller, ref name.Reference) (*imageSource, error) {
	desc, err := puller.Get(ctx, ref)
	if err != nil {
		return nil, fmt.Errorf("pulling image %q: %w", ref, dockerTagManifestError(ref, err))
	}
	src, err := dockerDescriptorImage(desc)
	if err != nil {
		return nil, fmt.Errorf("opening image %q: %w", ref, err)
	}
	src.Puller, src.Reference, src.Digest = puller, ref, desc.Digest
	return src, nil
}

// Only an explicit registry error for a tag's initial manifest GET is stale
// inventory. Missing index children, configs, or layers must remain fatal.
func dockerTagManifestError(ref name.Reference, err error) error {
	if _, ok := ref.(name.Tag); !ok {
		return err
	}
	var response *transport.Error
	if !errors.As(err, &response) || response.StatusCode != http.StatusNotFound || len(response.Errors) == 0 {
		return err
	}
	for _, diagnostic := range response.Errors {
		if diagnostic.Code != transport.ManifestUnknownErrorCode {
			return err
		}
		// Some registries misuse MANIFEST_UNKNOWN for failed artifact content
		// negotiation. That is a retrieval failure, not a missing tag.
		message := strings.ToLower(diagnostic.Message)
		if strings.Contains(message, "accept header") || strings.Contains(message, "oci artifact") {
			return err
		}
	}
	return fmt.Errorf("%w: %w", errDockerTagMissing, err)
}

func dockerDescriptorImage(desc *remote.Descriptor) (*imageSource, error) {
	if mediaType, _, err := mime.ParseMediaType(string(desc.MediaType)); err == nil {
		desc.MediaType = registrytypes.MediaType(mediaType)
	}
	var artifact dockerArtifact
	if err := json.Unmarshal(desc.Manifest, &artifact); err != nil {
		return nil, err
	}
	if artifact.MediaType == "" {
		artifact.MediaType = string(desc.MediaType)
	}
	if artifact.isArtifact() || artifact.isArtifactIndex() {
		artifact.Raw = desc.Manifest
		return &imageSource{Artifact: &artifact, ParallelLayers: true}, nil
	}
	schema1 := desc.MediaType.IsSchema1()
	if !schema1 && !desc.MediaType.IsImage() && !desc.MediaType.IsIndex() {
		// Some older registries serve the manifest as generic JSON.
		var header struct{ SchemaVersion int }
		schema1 = json.Unmarshal(desc.Manifest, &header) == nil && header.SchemaVersion == 1
	}
	var img v1.Image
	var err error
	if schema1 {
		img, err = desc.Schema1()
	} else {
		img, err = desc.Image()
		if err != nil && desc.MediaType.IsIndex() {
			img, err = dockerNonDefaultPlatform(desc, err)
		}
	}
	if err != nil {
		return nil, err
	}
	// Image() may have resolved an index to an unmarked artifact child.
	raw, err := img.RawManifest()
	if err != nil {
		return nil, err
	}
	var resolved dockerArtifact
	if err := json.Unmarshal(raw, &resolved); err != nil {
		return nil, err
	}
	var index *dockerIndex
	if desc.MediaType.IsIndex() {
		selected, err := img.Digest()
		if err != nil {
			return nil, err
		}
		if index, err = newDockerIndex(desc, selected); err != nil {
			return nil, err
		}
	}
	if resolved.isArtifact() {
		resolved.Raw = raw
		return &imageSource{Artifact: &resolved, ParallelLayers: true, Index: index}, nil
	}
	return &imageSource{Image: img, ParallelLayers: true, Schema1: schema1, Index: index}, nil
}

func dockerNonDefaultPlatform(desc *remote.Descriptor, defaultErr error) (v1.Image, error) {
	index, err := desc.ImageIndex()
	if err != nil {
		return nil, defaultErr
	}
	manifest, err := index.IndexManifest()
	if err != nil {
		return nil, defaultErr
	}
	for _, child := range manifest.Manifests {
		p := child.Platform
		if p != nil && p.OS == "linux" && p.Architecture == "amd64" {
			return nil, defaultErr
		}
	}
	for _, child := range manifest.Manifests {
		p := child.Platform
		if child.MediaType.IsImage() && p != nil && p.OS != "unknown" && p.Architecture != "unknown" {
			return index.Image(child.Digest)
		}
	}
	return nil, defaultErr
}

type schema1HistoryEntry struct {
	V1Compatibility string `json:"v1Compatibility"`
}

func dockerSchema1History(manifest []byte) ([]schema1HistoryEntry, error) {
	var parsed struct {
		History []schema1HistoryEntry `json:"history"`
	}
	if err := json.Unmarshal(manifest, &parsed); err != nil {
		return nil, fmt.Errorf("decoding Docker schema 1 manifest: %w", err)
	}
	return parsed.History, nil
}

func dockerTagCreated(src *imageSource, manifest []byte) (time.Time, error) {
	if src.Artifact != nil {
		if created := src.Artifact.Annotations["org.opencontainers.image.created"]; created != "" {
			return time.Parse(time.RFC3339Nano, created)
		}
		return time.Time{}, nil
	}
	if src.Schema1 {
		history, err := dockerSchema1History(manifest)
		if err != nil || len(history) == 0 {
			return time.Time{}, err
		}
		var config struct {
			Created time.Time `json:"created"`
		}
		err = json.Unmarshal([]byte(history[0].V1Compatibility), &config)
		return config.Created, err
	}
	config, err := src.Image.ConfigFile()
	if err != nil {
		return time.Time{}, err
	}
	if !config.Created.IsZero() {
		return config.Created.Time, nil
	}
	var annotated struct {
		Annotations map[string]string `json:"annotations"`
	}
	if err := json.Unmarshal(manifest, &annotated); err != nil {
		return time.Time{}, err
	}
	if created := annotated.Annotations["org.opencontainers.image.created"]; created != "" {
		return time.Parse(time.RFC3339Nano, created)
	}
	return time.Time{}, nil
}
