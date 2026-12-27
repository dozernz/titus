package enum

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	registrytypes "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

type dockerTestResponse struct {
	mediaType registrytypes.MediaType
	body      []byte
}

func TestDockerRegistryEnumeration(t *testing.T) {
	routes := map[string]dockerTestResponse{
		"/v2/":                             {body: []byte("{}")},
		"/v2/_catalog":                     {body: []byte(`{"repositories":["team/modern","team/empty"]}`)},
		"/v2/_catalog?page=2":              {body: []byte(`{"repositories":["team/legacy","team/modern"]}`)},
		"/v2/team/legacy/tags/list":        {body: []byte(`{"tags":["latest"]}`)},
		"/v2/team/legacy/tags/list?page=2": {body: []byte(`{"tags":["stable","latest"]}`)},
		"/v2/team/modern/tags/list":        {body: []byte(`{"tags":["latest","edge"]}`)},
		"/v2/team/empty/tags/list":         {body: []byte(`{"tags":null}`)},
	}
	addDockerTestImage(t, routes, "team/legacy", "latest", "2024-01-01T00:00:00Z", true)
	addDockerTestImage(t, routes, "team/legacy", "stable", "2025-01-01T00:00:00Z", true)
	addDockerTestImage(t, routes, "team/modern", "latest", "2024-01-01T00:00:00Z", false)
	addDockerTestImage(t, routes, "team/modern", "edge", "2026-01-01T00:00:00Z", false)
	edge := routes["/v2/team/modern/manifests/edge"]
	digest, size, err := v1.SHA256(bytes.NewReader(edge.body))
	require.NoError(t, err)
	routes["/v2/team/modern/manifests/"+digest.String()] = edge
	index, err := json.Marshal(v1.IndexManifest{
		SchemaVersion: 2,
		MediaType:     registrytypes.OCIImageIndex,
		Manifests: []v1.Descriptor{
			{MediaType: edge.mediaType, Digest: digest, Size: size, Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}},
		},
	})
	require.NoError(t, err)
	routes["/v2/team/modern/manifests/edge"] = dockerTestResponse{registrytypes.OCIImageIndex, index}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.Path
		if r.URL.Query().Get("page") == "2" {
			key += "?page=2"
		}
		response, ok := routes[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if key == "/v2/_catalog" || key == "/v2/team/legacy/tags/list" {
			w.Header().Set("Link", "<"+key+"?page=2>; rel=\"next\"")
		}
		w.Header().Set("Content-Type", string(response.mediaType))
		w.Header().Set("Content-Length", fmt.Sprint(len(response.body)))
		_, _ = w.Write(response.body)
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	plainHTTP := false

	registry, err := NewDockerRegistryEnumerator("docker://"+host, false, &plainHTTP, Config{})
	require.NoError(t, err)
	repositories, err := registry.ListRepositories(t.Context())
	require.NoError(t, err)
	var names []string
	for _, repo := range repositories {
		names = append(names, repo.Name())
	}
	require.Equal(t, []string{host + "/team/empty", host + "/team/legacy", host + "/team/modern"}, names)
	var progress []string
	registry.ProgressFunc = func(format string, args ...any) {
		progress = append(progress, fmt.Sprintf(format, args...))
	}
	require.Equal(t, []string{"team/legacy:stable", "team/modern:edge"}, dockerTestLayerContents(t, registry))
	require.Equal(t, "Listing repositories on "+host, progress[0])
	require.Contains(t, progress, "Found 3 repositories")
	require.Contains(t, progress, "Repository 1/3 "+host+"/team/empty: found 0 tags")
	require.Contains(t, progress, "Checking tag 2/2 "+host+"/team/legacy:stable for newest image")
	require.Contains(t, progress, "Selected newest tag "+host+"/team/modern:edge")
	require.Equal(t, "Finished reading repository 3/3 "+host+"/team/modern", progress[len(progress)-1])

	progress = nil
	registry.ScanAllTags = true
	require.ElementsMatch(t, []string{
		"team/legacy:latest", "team/legacy:stable", "team/modern:edge", "team/modern:latest",
	}, dockerTestLayerContents(t, registry))
	require.Contains(t, progress, "Tag 2/2 "+host+"/team/modern:latest: fetching image metadata")
	require.Contains(t, progress, "Finished reading tag 2/2 "+host+"/team/modern:latest")
	var imageProgress []string
	for _, message := range progress {
		if strings.HasSuffix(message, " images processed") {
			imageProgress = append(imageProgress, message)
		}
	}
	require.Equal(t, []string{
		"0/4 images processed", "1/4 images processed", "2/4 images processed",
		"3/4 images processed", "4/4 images processed",
	}, imageProgress)

	allTags, err := NewDockerRegistryEnumerator(host+"/team/legacy:stable", true, &plainHTTP, Config{})
	require.NoError(t, err)
	progress = nil
	allTags.ProgressFunc = registry.ProgressFunc
	require.Equal(t, []string{"team/legacy:latest", "team/legacy:stable"}, dockerTestLayerContents(t, allTags))
	require.Contains(t, progress, "Found 1 repositories")
	require.Contains(t, progress, "Reading image "+host+"/team/legacy:stable: metadata and layer contents")
	require.Contains(t, progress, "Finished reading image "+host+"/team/legacy:stable")
	require.Contains(t, progress, "Finished reading tag 2/2 "+host+"/team/legacy:stable")

	single := NewDockerImageEnumerator(host+"/team/legacy:stable", Config{})
	single.RegistryTLS = &plainHTTP
	require.Equal(t, []string{"team/legacy:stable"}, dockerTestLayerContents(t, single))

	registry.ImageLimit = 3
	progress = nil
	require.Len(t, dockerTestLayerContents(t, registry), 3)
	require.Contains(t, progress, "0/3 images processed")
	require.Contains(t, progress, "3/3 images processed")
	require.NotContains(t, progress, "4/4 images processed")
	registry.ImageLimit = 0

	// Hub timestamps rank tags by their last update even when the creation
	// dates in their image configs would put them in the opposite order.
	var hubLayers []string
	err = registry.scanNewestTag(t.Context(), registry.registry.Repo("team/modern"), []DockerTag{
		{Name: "edge", Timestamp: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)},
		{Name: "latest", Timestamp: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)},
	}, func(content []byte, _ types.BlobID, prov types.Provenance) error {
		if _, ok := prov.(types.ArchiveProvenance); ok {
			hubLayers = append(hubLayers, string(content))
		}
		return nil
	}, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"team/modern:latest"}, hubLayers)

	t.Run("failed image does not advance overall progress", func(t *testing.T) {
		registry.ImageWorkers = 1
		route := "/v2/team/modern/manifests/edge"
		response := routes[route]
		delete(routes, route)
		t.Cleanup(func() { routes[route] = response })
		progress = nil
		err := registry.Enumerate(t.Context(), func([]byte, types.BlobID, types.Provenance) error { return nil })
		require.Error(t, err)
		require.Contains(t, progress, "2/4 images processed")
		require.NotContains(t, progress, "3/4 images processed")
		require.NotContains(t, progress, "4/4 images processed")
	})
	t.Run("empty registry", func(t *testing.T) {
		route := "/v2/_catalog"
		response := routes[route]
		routes[route] = dockerTestResponse{body: []byte(`{"repositories":[]}`)}
		page := routes[route+"?page=2"]
		routes[route+"?page=2"] = dockerTestResponse{body: []byte(`{"repositories":[]}`)}
		t.Cleanup(func() {
			routes[route] = response
			routes[route+"?page=2"] = page
		})
		progress = nil
		require.Empty(t, dockerTestLayerContents(t, registry))
		require.Contains(t, progress, "0/0 images processed")
	})
}

func dockerTestLayerContents(t *testing.T, enumerator Enumerator) []string {
	t.Helper()
	var layers []string
	var mu sync.Mutex
	err := enumerator.Enumerate(t.Context(), func(content []byte, _ types.BlobID, prov types.Provenance) error {
		mu.Lock()
		defer mu.Unlock()
		if _, ok := prov.(types.ArchiveProvenance); ok {
			layers = append(layers, string(content))
		}
		return nil
	})
	require.NoError(t, err)
	return layers
}

func addDockerTestImage(t *testing.T, routes map[string]dockerTestResponse, repo, tag, created string, schema1 bool) {
	t.Helper()
	root := "/v2/" + repo
	layer := buildTar(t, map[string][]byte{"run.txt": []byte(repo + ":" + tag)})
	layerDigest, layerSize := addDockerTestLayer(t, routes, root, layer)

	var manifest []byte
	mediaType := registrytypes.DockerManifestSchema2
	if schema1 {
		mediaType = registrytypes.DockerManifestSchema1
		emptyDigest, _ := addDockerTestLayer(t, routes, root, buildTar(t, nil))
		olderConfig := `{"created":"2000-01-01T00:00:00Z"}`
		if tag == "latest" {
			// Deliberately contradict history[0] so taking the maximum is wrong.
			olderConfig = `{"created":"2099-01-01T00:00:00Z"}`
			mediaType = registrytypes.DockerManifestSchema1Signed
		}
		encoded, err := json.Marshal(map[string]any{
			"schemaVersion": 1,
			"fsLayers":      []map[string]string{{"blobSum": layerDigest.String()}, {"blobSum": emptyDigest.String()}},
			"history": []schema1HistoryEntry{
				{V1Compatibility: fmt.Sprintf(`{"created":%q}`, created)},
				{V1Compatibility: olderConfig},
			},
		})
		require.NoError(t, err)
		manifest = encoded
	} else {
		diffID, _, err := v1.SHA256(bytes.NewReader(layer))
		require.NoError(t, err)
		config := fmt.Appendf(nil, `{"architecture":"amd64","os":"linux","created":%q,"rootfs":{"type":"layers","diff_ids":[%q]}}`, created, diffID.String())
		digest, size, err := v1.SHA256(bytes.NewReader(config))
		require.NoError(t, err)
		routes[root+"/blobs/"+digest.String()] = dockerTestResponse{body: config}
		manifest, err = json.Marshal(v1.Manifest{
			SchemaVersion: 2,
			MediaType:     mediaType,
			Config:        v1.Descriptor{MediaType: registrytypes.DockerConfigJSON, Digest: digest, Size: size},
			Layers:        []v1.Descriptor{{MediaType: registrytypes.DockerLayer, Digest: layerDigest, Size: layerSize}},
		})
		require.NoError(t, err)
	}
	routes[root+"/manifests/"+tag] = dockerTestResponse{mediaType, manifest}
}

func addDockerTestLayer(t *testing.T, routes map[string]dockerTestResponse, root string, tar []byte) (v1.Hash, int64) {
	t.Helper()
	var compressed bytes.Buffer
	zip := gzip.NewWriter(&compressed)
	_, err := zip.Write(tar)
	require.NoError(t, err)
	require.NoError(t, zip.Close())
	digest, size, err := v1.SHA256(bytes.NewReader(compressed.Bytes()))
	require.NoError(t, err)
	routes[root+"/blobs/"+digest.String()] = dockerTestResponse{body: compressed.Bytes()}
	return digest, size
}

func TestDockerHubTagPagination(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") == "2" {
			_, _ = fmt.Fprint(w, `{"results":[{"name":"edge","last_updated":"2026-11-08T14:24:47.120919Z"}],"next":null}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"results":[{"name":"latest","last_updated":"2025-01-01T00:00:00Z"}],"next":"?page=2"}`)
	}))
	defer server.Close()
	endpoint, err := url.Parse(server.URL + "/v2/namespaces/library/repositories/alpine/tags")
	require.NoError(t, err)
	tags, err := fetchDockerHubEntries(t.Context(), server.Client(), endpoint)
	require.NoError(t, err)
	require.Len(t, tags, 2)
	require.Equal(t, "edge", tags[1].Name)
	require.True(t, tags[1].Timestamp.After(tags[0].Timestamp))

	registry, err := NewDockerRegistryEnumerator("docker.io/library", false, nil, Config{})
	require.NoError(t, err)
	require.Equal(t, name.DefaultRegistry, registry.registry.RegistryStr())
	require.Equal(t, "library", registry.hubNamespace)
	_, err = NewDockerRegistryEnumerator("docker.io", false, nil, Config{})
	require.ErrorContains(t, err, "requires a namespace")
	_, err = NewDockerRegistryEnumerator(strings.TrimPrefix(server.URL, "http://")+"/team/app", false, nil, Config{})
	require.ErrorContains(t, err, "expected a Docker registry host")
}
