package enum

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestExperimentalBinaryExtraction(t *testing.T) {
	binary := []byte{0, 0xff, 0, 1, 0, 0}
	binary = append(binary, []byte("synthetic_ascii")...)
	binary = append(binary, 0, 0, 0xff)
	binary = append(binary, encodeUTF16(t, "synthetic_wide_le", false, false)...)
	binary = append(binary, 0, 0, 0xff, 0xff)
	binary = append(binary, encodeUTF16(t, "synthetic_wide_be", true, false)...)

	limits := DefaultExtractionLimits()
	_, err := ExtractText("app.dll", binary, limits)
	require.ErrorContains(t, err, "unsupported file type")
	limits.ExperimentalBinaryScan = true
	got, err := ExtractText("app.dll", binary, limits)
	require.NoError(t, err)
	require.Equal(t, []ExtractedContent{{Name: "strings", Content: []byte("synthetic_ascii\nsynthetic_wide_le\nsynthetic_wide_be\n")}}, got)
	limits.MaxSize = int64(len(binary) - 1)
	got, err = ExtractText("app.dll", binary, limits)
	require.NoError(t, err)
	require.Empty(t, got)
}

func TestExperimentalDockerLayerExtraction(t *testing.T) {
	const nestedText = "synthetic_nested_UTF16_text"
	wide := encodeUTF16(t, nestedText, false, true)
	binary := append([]byte{0, 0xff, 0}, []byte("synthetic_binary_text")...)
	var zipped bytes.Buffer
	zw := zip.NewWriter(&zipped)
	for name, content := range map[string][]byte{"inner.txt": wide, "inner.dll": binary} {
		entry, err := zw.Create(name)
		require.NoError(t, err)
		_, err = entry.Write(content)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())

	var gzipped bytes.Buffer
	gw := gzip.NewWriter(&gzipped)
	gw.Name = "text.txt"
	_, err := gw.Write(wide)
	require.NoError(t, err)
	require.NoError(t, gw.Close())

	archive := buildDockerImageArchive(t, map[string][]byte{
		"app.dll": binary, "bundle.zip": zipped.Bytes(),
		"bundle.tar": buildTar(t, map[string][]byte{"inner.txt": wide}),
		"text.gz":    gzipped.Bytes(),
	})
	for _, enabled := range []bool{false, true} {
		limits := DefaultExtractionLimits()
		limits.ExperimentalBinaryScan = enabled
		enumerator := NewDockerImageEnumerator("example/app:latest", Config{
			ExtractArchives: "all", ExtractLimits: limits,
		})
		enumerator.openFunc = imageFromBytesOpenFunc(t, archive, "example/app:latest")
		found := make(map[string]string)
		err := enumerator.Enumerate(context.Background(), func(content []byte, id types.BlobID, prov types.Provenance) error {
			require.Equal(t, types.ComputeBlobID(content), id)
			if p, ok := prov.(types.ArchiveProvenance); ok {
				found[p.MemberPath] = string(content)
			}
			return nil
		})
		require.NoError(t, err)
		if enabled {
			require.Equal(t, "synthetic_binary_text\n", found["strings"])
			require.Equal(t, "synthetic_binary_text\n", found["inner.dll:strings"])
			require.Equal(t, nestedText, found["inner.txt"])
			require.Equal(t, nestedText, found["text.txt"])
		} else {
			require.Empty(t, found)
		}
	}
}

func BenchmarkExtractBinaryStrings(b *testing.B) {
	pattern := []byte("\x00\xff\x17\x00synthetic_narrow_string\x00\x00w\x00i\x00d\x00e\x00\xff\x00")
	content := bytes.Repeat(pattern, (1<<20)/len(pattern))
	limits := DefaultExtractionLimits()
	limits.ExperimentalBinaryScan = true
	b.SetBytes(int64(len(content)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		extractBinaryStrings(content, &extractState{limits: limits})
	}
}

func TestNuGetPackageExtraction(t *testing.T) {
	zipPackage := func(entries map[string][]byte) []byte {
		var archive bytes.Buffer
		writer := zip.NewWriter(&archive)
		for name, content := range entries {
			entry, err := writer.Create(name)
			require.NoError(t, err)
			_, err = entry.Write(content)
			require.NoError(t, err)
		}
		require.NoError(t, writer.Close())
		return archive.Bytes()
	}
	symbols := zipPackage(map[string][]byte{
		"settings.txt": encodeUTF16(t, "synthetic_unicode_text", false, true),
		"lib/app.dll":  append([]byte{0, 0xff, 0}, []byte("synthetic_binary_text")...),
	})
	packageData := zipPackage(map[string][]byte{
		"app.nuspec":     []byte("<package>synthetic_package_text</package>"),
		"symbols.snupkg": symbols,
	})
	archive := buildDockerImageArchive(t, map[string][]byte{
		"app.nupkg": packageData, "symbols.snupkg": symbols,
	})

	for _, enabled := range []bool{false, true} {
		limits := DefaultExtractionLimits()
		limits.ExperimentalBinaryScan = enabled
		enumerator := NewDockerImageEnumerator("example/nuget:latest", Config{
			ExtractArchives: "all", ExtractLimits: limits,
		})
		enumerator.openFunc = imageFromBytesOpenFunc(t, archive, "example/nuget:latest")
		found := make(map[string]string)
		err := enumerator.Enumerate(t.Context(), func(content []byte, id types.BlobID, prov types.Provenance) error {
			require.Equal(t, types.ComputeBlobID(content), id)
			if p, ok := prov.(types.ArchiveProvenance); ok {
				found[p.MemberPath] = string(content)
			}
			return nil
		})
		require.NoError(t, err)
		require.Equal(t, "<package>synthetic_package_text</package>", found["app.nuspec"])
		if enabled {
			require.Equal(t, "synthetic_unicode_text", found["symbols.snupkg:settings.txt"])
			require.Equal(t, "synthetic_binary_text\n", found["symbols.snupkg:lib/app.dll:strings"])
			require.Equal(t, "synthetic_unicode_text", found["settings.txt"])
			require.Equal(t, "synthetic_binary_text\n", found["lib/app.dll:strings"])
		} else {
			require.Len(t, found, 1)
		}
	}
}
