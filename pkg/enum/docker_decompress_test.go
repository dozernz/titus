package enum

import (
	"bytes"
	"compress/gzip"
	"io"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/klauspost/compress/zstd"
	"github.com/stretchr/testify/require"
)

type decompressionTestLayer struct {
	v1.Layer
	content []byte
	closed  bool
}
type decompressionSource struct {
	io.Reader
	owner *decompressionTestLayer
}

func (r *decompressionSource) Close() error { r.owner.closed = true; return nil }
func (l *decompressionTestLayer) Compressed() (io.ReadCloser, error) {
	return &decompressionSource{bytes.NewReader(l.content), l}, nil
}

func TestDockerLayerDecompression(t *testing.T) {
	payload := bytes.Repeat([]byte("layer payload\n"), 10000)
	var gzipBuf bytes.Buffer
	w := gzip.NewWriter(&gzipBuf)
	_, err := w.Write(payload)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	z, err := zstd.NewWriter(nil)
	require.NoError(t, err)
	compressedZstd := z.EncodeAll(payload, nil)
	z.Close()
	badCRC := bytes.Clone(gzipBuf.Bytes())
	badCRC[len(badCRC)-8] ^= 0xff
	for _, tc := range []struct {
		name      string
		raw, want []byte
		bad       bool
	}{
		{"gzip", gzipBuf.Bytes(), payload, false},
		{"concatenated gzip", append(bytes.Clone(gzipBuf.Bytes()), gzipBuf.Bytes()...), append(bytes.Clone(payload), payload...), false},
		{"zstd", compressedZstd, payload, false},
		{"uncompressed", payload, payload, false},
		{"short uncompressed", []byte("hi"), []byte("hi"), false},
		{"invalid checksum", badCRC, nil, true},
		{"truncated gzip", gzipBuf.Bytes()[:gzipBuf.Len()-6], nil, true},
		{"truncated zstd", compressedZstd[:len(compressedZstd)-6], nil, true},
		{"invalid header", []byte{0x1f, 0x8b, 0, 0, 0, 0, 0, 0, 0, 0}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			layer := &decompressionTestLayer{content: tc.raw}
			r, err := openDockerLayer(layer)
			if err != nil {
				require.True(t, tc.bad)
				require.True(t, layer.closed)
				return
			}
			got, err := io.ReadAll(r)
			if tc.bad {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				require.Equal(t, tc.want, got)
			}
			require.NoError(t, r.Close())
			require.True(t, layer.closed)
		})
	}
}
