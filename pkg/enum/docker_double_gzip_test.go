package enum

import (
	"bytes"
	"compress/gzip"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

// Some registry layers are gzipped twice, so one is left after the layer is
// decompressed.
func TestDockerLayerGzippedTwice(t *testing.T) {
	var layer bytes.Buffer
	w := gzip.NewWriter(&layer)
	_, err := w.Write(buildTar(t, map[string][]byte{"app/config.txt": []byte("secret")}))
	require.NoError(t, err)
	require.NoError(t, w.Close())

	read := func(layer []byte) (files []string, err error) {
		image := &DockerImageEnumerator{Image: "image"}
		err = image.processLayer(t.Context(), "layer", bytes.NewReader(layer), func(content []byte, _ types.BlobID, prov types.Provenance) error {
			files = append(files, prov.(types.ArchiveProvenance).MemberPath+"="+string(content))
			return nil
		})
		return files, err
	}
	files, err := read(layer.Bytes())
	require.NoError(t, err)
	require.Equal(t, []string{"app/config.txt=secret"}, files)

	_, err = read(layer.Bytes()[:layer.Len()/2])
	require.ErrorContains(t, err, "reading docker layer", "a damaged layer is still an error")
}
