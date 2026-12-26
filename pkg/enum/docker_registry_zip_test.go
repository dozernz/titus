package enum

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	registrytypes "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestDockerRegistryZIPScansTaggedImages(t *testing.T) {
	// Go can report Windows-style member names as insecure for extraction.
	// They are valid inputs here because the scanner never extracts paths.
	t.Setenv("GODEBUG", "zipinsecurepath=0")
	routes := make(map[string]dockerTestResponse)
	addDockerTestImage(t, routes, "official/team/legacy", "stable", "2024-06-23T07:18:00Z", true)
	addDockerTestImage(t, routes, "official/team/modern", "linux", "2024-06-23T07:45:00Z", false)
	addDockerTestImage(t, routes, "official/team/modern", "windows", "2024-06-23T08:04:00Z", false)

	foreignDigest, _, err := v1.SHA256(strings.NewReader("omitted foreign layer"))
	require.NoError(t, err)
	windowsPath := "/v2/official/team/modern/manifests/windows"
	windows := routes[windowsPath]
	var manifest v1.Manifest
	require.NoError(t, json.Unmarshal(windows.body, &manifest))
	manifest.Layers = append(manifest.Layers, v1.Descriptor{
		MediaType: registrytypes.DockerForeignLayer,
		Digest:    foreignDigest,
		URLs:      []string{"https://layers.example.invalid/foreign"},
	})
	windows.body, err = json.Marshal(manifest)
	require.NoError(t, err)
	routes[windowsPath] = windows

	entries := map[string][]byte{
		"BuildVersion.txt":          []byte("1.2404.7.0\n"),
		"ForeignLayersIncluded.txt": []byte("No\n"),
		"ImageList.txt":             []byte("export metadata\n"),
	}
	for route, response := range routes {
		if _, digest, ok := strings.Cut(route, "/blobs/"); ok {
			hash, err := v1.NewHash(digest)
			require.NoError(t, err)
			entries[registryZIPBlobPath(hash)] = response.body
		}
	}
	modern := v1.IndexManifest{SchemaVersion: 2, MediaType: registrytypes.OCIImageIndex}
	for _, osName := range []string{"linux", "windows"} {
		child := routes["/v2/official/team/modern/manifests/"+osName]
		digest, size, err := v1.SHA256(bytes.NewReader(child.body))
		require.NoError(t, err)
		entries[registryZIPBlobPath(digest)] = child.body
		modern.Manifests = append(modern.Manifests, v1.Descriptor{
			MediaType: child.mediaType, Digest: digest, Size: size,
			Platform: &v1.Platform{OS: osName, Architecture: "amd64"},
		})
	}
	rawIndex, err := json.Marshal(modern)
	require.NoError(t, err)
	for ref, manifest := range map[string][]byte{
		"official/team/legacy:/stable":          routes["/v2/official/team/legacy/manifests/stable"].body,
		"official/team/modern:/main-1.2404.7.0": rawIndex,
		"official/team/modern:/latest":          rawIndex,
	} {
		repo, tag, _ := strings.Cut(ref, ":/")
		digest, _, err := v1.SHA256(bytes.NewReader(manifest))
		require.NoError(t, err)
		entries[registryZIPBlobPath(digest)] = manifest
		link := "Layers/docker/registry/v2/repositories/" + repo + "/_manifests/tags/" + tag
		entries[link+"/current/link"] = []byte(digest.String() + "\r\n")
		entries[link+"/index/sha256/"+foreignDigest.Hex+"/link"] = []byte(foreignDigest.String())
	}

	filename := writeDockerRegistryZIPFixture(t, entries, true)
	enumerator := NewDockerImageEnumerator("docker://"+filename, Config{NumReaders: 3})
	var warnings []string
	enumerator.WarnFunc = func(format string, args ...any) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	}
	var progress []string
	enumerator.ProgressFunc = func(format string, args ...any) {
		progress = append(progress, fmt.Sprintf(format, args...))
	}
	var mu sync.Mutex
	type fileHit struct{ contents, archivePath string }
	var files []fileHit
	var configPaths []string
	err = enumerator.Enumerate(t.Context(), func(content []byte, _ types.BlobID, prov types.Provenance) error {
		mu.Lock()
		defer mu.Unlock()
		switch p := prov.(type) {
		case types.ArchiveProvenance:
			files = append(files, fileHit{string(content), p.ArchivePath})
		case types.ExtendedProvenance:
			if filename, ok := p.Payload["path"].(string); ok && strings.HasSuffix(filename, "/config.json") {
				configPaths = append(configPaths, filename)
			}
		}
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, []string{
		"Opening registry ZIP DockerRegistry.zip",
		"Registry ZIP contains 3 tagged images across 2 repositories",
		"Finished reading image 1/3 official/team/legacy:stable",
		"Finished reading image 2/3 official/team/modern:latest",
		"Finished reading image 3/3 official/team/modern:main-1.2404.7.0",
	}, progress)
	require.Len(t, warnings, 1)
	require.Contains(t, warnings[0], foreignDigest.String())
	require.Len(t, configPaths, 5)
	require.Len(t, files, 5)
	var found []string
	for _, f := range files {
		require.Contains(t, f.archivePath, "DockerRegistry.zip/official/team/")
		_, taggedPath, _ := strings.Cut(f.archivePath, "DockerRegistry.zip/")
		tag, _, _ := strings.Cut(taggedPath, "/sha256:")
		found = append(found, tag+"="+f.contents)
	}
	require.ElementsMatch(t, []string{
		"official/team/legacy:stable=official/team/legacy:stable",
		"official/team/modern:latest=official/team/modern:linux",
		"official/team/modern:latest=official/team/modern:windows",
		"official/team/modern:main-1.2404.7.0=official/team/modern:linux",
		"official/team/modern:main-1.2404.7.0=official/team/modern:windows",
	}, found)

	second := filepath.Join(t.TempDir(), "Other Registry.zip")
	data, err := os.ReadFile(filename)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(second, data, 0o600))
	layerReads, layerReuses := 0, 0
	metadataReads, metadataReuses := 0, 0
	var replayedPaths []string
	err = enumerator.EnumerateRegistryZIPs(t.Context(), []string{filename, second}, func(_ []byte, _ types.BlobID, prov types.Provenance) error {
		mu.Lock()
		defer mu.Unlock()
		if _, ok := prov.(types.ArchiveProvenance); ok {
			layerReads++
		} else {
			metadataReads++
		}
		return nil
	}, func(_ types.BlobID, size int64, prov types.Provenance) error {
		require.Positive(t, size)
		replayedPaths = append(replayedPaths, prov.Path())
		if _, ok := prov.(types.ArchiveProvenance); ok {
			layerReuses++
		} else {
			metadataReuses++
		}
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, 3, layerReads)
	require.Equal(t, 7, layerReuses)
	require.Positive(t, metadataReuses)
	require.Less(t, metadataReads, metadataReuses)
	require.Contains(t, strings.Join(replayedPaths, "\n"), "Other Registry.zip/official/team/modern:main-1.2404.7.0/")
}

func TestDockerRegistryZIPMissingBlob(t *testing.T) {
	missing, _, err := v1.SHA256(strings.NewReader("missing"))
	require.NoError(t, err)
	filename := writeDockerRegistryZIPFixture(t, map[string][]byte{
		"docker/registry/v2/repositories/team/image/_manifests/tags/stable/current/link": []byte(missing.String()),
	}, false)
	enumerator := NewDockerImageEnumerator(filename, Config{})
	err = enumerator.Enumerate(t.Context(), func([]byte, types.BlobID, types.Provenance) error { return nil })
	require.ErrorContains(t, err, "team/image:stable")
	require.ErrorContains(t, err, "blob "+missing.String()+" is missing")
}

func registryZIPBlobPath(digest v1.Hash) string {
	return "Layers/docker/registry/v2/blobs/" + digest.Algorithm + "/" + digest.Hex[:2] + "/" + digest.Hex + "/data"
}

func TestDockerRegistryZIPImageLimit(t *testing.T) {
	manifest := []byte(`{"schemaVersion":1,"fsLayers":[],"history":[{"v1Compatibility":"{}"}]}`)
	digest, _, err := v1.SHA256(bytes.NewReader(manifest))
	require.NoError(t, err)
	entries := map[string][]byte{registryZIPBlobPath(digest): manifest}
	for _, tag := range []string{"a", "b", "c"} {
		entries["Layers/docker/registry/v2/repositories/team/app/_manifests/tags/"+tag+"/current/link"] = []byte(digest.String())
	}
	first := writeDockerRegistryZIPFixture(t, entries, false)
	second := writeDockerRegistryZIPFixture(t, entries, false)
	image := NewDockerImageEnumerator(first, Config{})
	for _, tc := range []struct{ limit, want int }{{1, 1}, {4, 4}, {0, 6}, {20, 6}} {
		t.Run(fmt.Sprintf("limit=%d", tc.limit), func(t *testing.T) {
			image.RegistryImageLimit = tc.limit
			var paths []string
			visit := func(_ []byte, _ types.BlobID, prov types.Provenance) error {
				if strings.HasSuffix(prov.Path(), "/config.json") {
					paths = append(paths, prov.Path())
				}
				return nil
			}
			require.NoError(t, image.EnumerateRegistryZIPs(t.Context(), []string{first, second}, visit, nil))
			require.Len(t, paths, tc.want)
		})
	}
	image.RegistryImageLimit = 1
	for range 2 {
		configs := 0
		require.NoError(t, image.Enumerate(t.Context(), func(_ []byte, _ types.BlobID, prov types.Provenance) error {
			if strings.HasSuffix(prov.Path(), "/config.json") {
				configs++
			}
			return nil
		}))
		require.Equal(t, 1, configs, "each run starts with a fresh limit")
	}
}

func writeDockerRegistryZIPFixture(t *testing.T, entries map[string][]byte, windowsPaths bool) string {
	t.Helper()
	filename := filepath.Join(t.TempDir(), "DockerRegistry.zip")
	file, err := os.Create(filename)
	require.NoError(t, err)
	defer file.Close()
	writer := zip.NewWriter(file)
	for name, content := range entries {
		if windowsPaths {
			name = strings.ReplaceAll(name, "/", "\\")
		}
		entry, err := writer.Create(name)
		require.NoError(t, err)
		_, err = entry.Write(content)
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	return filename
}
