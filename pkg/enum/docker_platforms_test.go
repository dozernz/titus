package enum

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	registrytypes "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

// addDockerTestPlatforms tags team/app:stable as an index of amd64 and arm64.
func addDockerTestPlatforms(t *testing.T, routes map[string]dockerTestResponse) (index v1.Hash, children map[string]v1.Descriptor, manifests map[string]v1.Manifest) {
	t.Helper()
	children, manifests = map[string]v1.Descriptor{}, map[string]v1.Manifest{}
	var entries []v1.Descriptor
	for _, arch := range []string{"amd64", "arm64"} {
		addDockerTestImage(t, routes, "team/app", arch, "2025-01-01T00:00:00Z", false)
		child := routes["/v2/team/app/manifests/"+arch]
		var m v1.Manifest
		require.NoError(t, json.Unmarshal(child.body, &m))
		digest, size, err := v1.SHA256(bytes.NewReader(child.body))
		require.NoError(t, err)
		routes["/v2/team/app/manifests/"+digest.String()] = child
		children[arch] = v1.Descriptor{MediaType: child.mediaType, Digest: digest, Size: size, Platform: &v1.Platform{OS: "linux", Architecture: arch}}
		manifests[arch] = m
		entries = append(entries, children[arch])
	}
	raw, err := json.Marshal(v1.IndexManifest{SchemaVersion: 2, MediaType: registrytypes.OCIImageIndex, Manifests: entries})
	require.NoError(t, err)
	routes["/v2/team/app/manifests/stable"] = dockerTestResponse{registrytypes.OCIImageIndex, raw}
	routes["/v2/team/app/tags/list"] = dockerTestResponse{body: []byte(`{"tags":["stable"]}`)}
	routes["/v2/_catalog"] = dockerTestResponse{body: []byte(`{"repositories":["team/app"]}`)}
	index, _, err = v1.SHA256(bytes.NewReader(raw))
	require.NoError(t, err)
	return index, children, manifests
}

func TestDockerPlatforms(t *testing.T) {
	for _, tc := range []struct {
		all     bool
		missing string
	}{{}, {all: true}, {missing: "manifest"}, {all: true, missing: "manifest"}, {missing: "config"}} {
		for _, cached := range []bool{false, true} {
			t.Run(fmt.Sprintf("all=%t/missing=%s/cached=%t", tc.all, tc.missing, cached), func(t *testing.T) {
				routes := map[string]dockerTestResponse{"/v2/": {body: []byte("{}")}}
				index, children, manifests := addDockerTestPlatforms(t, routes)
				arm := children["arm64"].Digest.String()
				switch tc.missing {
				case "manifest":
					delete(routes, "/v2/team/app/manifests/"+arm)
				case "config":
					delete(routes, "/v2/team/app/blobs/"+manifests["arm64"].Config.Digest.String())
				}
				var gets, heads atomic.Int64
				server := dockerSizeTestServer(routes, &gets, &heads)
				defer server.Close()
				plainHTTP := false
				registry, err := NewDockerRegistryEnumerator(server.Listener.Addr().String(), false, &plainHTTP, Config{DockerAllPlatforms: tc.all})
				require.NoError(t, err)
				registry.ScanAllTags = true
				var warnings []string
				registry.WarnFunc = func(format string, args ...any) { warnings = append(warnings, fmt.Sprintf(format, args...)) }

				var mu sync.Mutex
				paths := map[string]bool{}
				record := func(prov types.Provenance) {
					mu.Lock()
					defer mu.Unlock()
					switch p := prov.(type) {
					case types.ExtendedProvenance:
						paths[p.Payload["path"].(string)] = true
					case types.ArchiveProvenance:
						paths[p.ArchivePath] = true
					}
				}
				var repeated func(types.BlobID, int64, types.Provenance) error
				if cached {
					repeated = func(_ types.BlobID, _ int64, prov types.Provenance) error { record(prov); return nil }
				}
				err = registry.EnumerateWithDuplicates(t.Context(), func(_ []byte, _ types.BlobID, prov types.Provenance) error {
					record(prov)
					return nil
				}, repeated)
				require.NoError(t, err)

				base := "docker://" + server.Listener.Addr().String() + "/team/app:stable/"
				want := map[string]bool{
					base + "manifest.json": true,
					base + "config.json":   true,
					base + "manifests/" + index.String() + "/manifest.json": true,
				}
				layers := func(prefix, arch string) {
					for p := range paths {
						if rest, ok := strings.CutPrefix(p, prefix+"sha256:"); ok && !strings.Contains(rest, "/") {
							want[p] = true
						}
					}
					found := false
					for p := range want {
						found = found || strings.HasPrefix(p, prefix+"sha256:")
					}
					require.True(t, found, "%s layers were not scanned", arch)
				}
				layers(base, "amd64")
				armBase := base + "manifests/" + arm + "/"
				if tc.missing != "manifest" {
					want[armBase+"manifest.json"] = true
					if tc.missing != "config" {
						want[armBase+"config.json"] = true
					}
					if tc.all {
						layers(armBase, "arm64")
					}
				}
				require.Equal(t, want, paths)
				if tc.missing == "" {
					require.Empty(t, warnings)
				} else {
					require.Len(t, warnings, 1)
					require.Contains(t, warnings[0], arm)
				}
			})
		}
	}
}

func TestDockerCompressedSizeAllPlatforms(t *testing.T) {
	routes := map[string]dockerTestResponse{"/v2/": {body: []byte("{}")}}
	_, _, manifests := addDockerTestPlatforms(t, routes)
	blobs := map[v1.Hash]int64{}
	for _, m := range manifests {
		blobs[m.Config.Digest] = m.Config.Size
		for _, layer := range m.Layers {
			blobs[layer.Digest] = layer.Size
		}
	}
	var want int64
	for _, size := range blobs {
		want += size
	}
	var gets, heads atomic.Int64
	server := dockerSizeTestServer(routes, &gets, &heads)
	defer server.Close()
	plainHTTP := false
	registry, err := NewDockerRegistryEnumerator(server.Listener.Addr().String(), false, &plainHTTP, Config{})
	require.NoError(t, err)
	src, err := pullDockerImage(t.Context(), registry.puller, registry.registry.Repo("team/app").Tag("stable"))
	require.NoError(t, err)
	src.AllPlatforms = true
	got, err := dockerCompressedSize(t.Context(), src)
	require.NoError(t, err)
	require.Equal(t, want, got)
	require.Zero(t, gets.Load())
}

func TestDockerRegistryZIPAttestationPayload(t *testing.T) {
	entries := map[string][]byte{}
	add := func(content []byte, mediaType registrytypes.MediaType) v1.Descriptor {
		digest, size, err := v1.SHA256(bytes.NewReader(content))
		require.NoError(t, err)
		entries[registryZIPBlobPath(digest)] = content
		return v1.Descriptor{MediaType: mediaType, Digest: digest, Size: size}
	}
	payload := []byte(`{"buildArg":"attestation-payload"}`)
	raw, err := json.Marshal(v1.Manifest{
		SchemaVersion: 2, MediaType: registrytypes.OCIManifestSchema1,
		Config: add([]byte(`{"architecture":"unknown","os":"unknown"}`), registrytypes.OCIConfigJSON),
		Layers: []v1.Descriptor{add(payload, "application/vnd.in-toto+json")},
	})
	require.NoError(t, err)
	attestation := add(raw, registrytypes.OCIManifestSchema1)
	attestation.Platform = &v1.Platform{OS: "unknown", Architecture: "unknown"}
	raw, err = json.Marshal(v1.IndexManifest{SchemaVersion: 2, MediaType: registrytypes.OCIImageIndex, Manifests: []v1.Descriptor{attestation}})
	require.NoError(t, err)
	index := add(raw, registrytypes.OCIImageIndex)
	root, _, _ := strings.Cut(registryZIPBlobPath(index.Digest), "blobs/")
	entries[root+"repositories/team/app/_manifests/tags/stable/current/link"] = []byte(index.Digest.String())

	found := false
	enumerator := NewDockerImageEnumerator(writeDockerRegistryZIPFixture(t, entries, false), Config{})
	require.NoError(t, enumerator.Enumerate(t.Context(), func(content []byte, _ types.BlobID, prov types.Provenance) error {
		if bytes.Equal(content, payload) {
			found = true
			require.Contains(t, prov.(types.ArchiveProvenance).ArchivePath, "/manifests/"+attestation.Digest.String()+"/blobs/")
		}
		return nil
	}))
	require.True(t, found, "attestation payload was not scanned")
}
