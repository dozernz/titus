package enum

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sniffZip(t *testing.T, name string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(name)
	require.NoError(t, err)
	_, err = w.Write(content)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func sniffTarGz(t *testing.T, name string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(content))}))
	_, err := tw.Write(content)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

// Archives without a known extension are recognised by their magic bytes,
// and nested levels are recorded in Members.
func TestExtractText_SniffsExtensionlessArchives(t *testing.T) {
	limits := DefaultExtractionLimits()
	secret := []byte("password=hunter2\n")

	tgz := sniffTarGz(t, "etc/app.env", secret)
	assert.Equal(t, ".tar.gz", sniffArchiveExt(tgz))
	got, err := ExtractText("blob", tgz, limits)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "etc/app.env", got[0].Name)
	assert.Equal(t, secret, got[0].Content)

	// A zip without extension holding an extensionless tar.gz.
	outer := sniffZip(t, "inner/data", tgz)
	assert.Equal(t, ".zip", sniffArchiveExt(outer))
	got, err = ExtractText("artifact", outer, limits)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "inner/data:etc/app.env", got[0].Name)
	assert.Equal(t, []string{"inner/data", "etc/app.env"}, got[0].Levels())

	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	_, _ = gw.Write(secret)
	require.NoError(t, gw.Close())
	assert.Equal(t, ".gz", sniffArchiveExt(gz.Bytes()))
	got, err = ExtractText("log.1", gz.Bytes(), limits)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, secret, got[0].Content)

	assert.Empty(t, sniffArchiveExt([]byte("plain text")))
	assert.True(t, shouldExtract(Config{ExtractArchives: "zip"}, "", outer))
	assert.False(t, shouldExtract(Config{ExtractArchives: "pdf"}, "", outer))
}
