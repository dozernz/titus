package enum

import (
	"bufio"
	"errors"
	"io"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	fastgzip "github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"
)

type dockerDecompressedReader struct {
	io.Reader
	decoder io.Closer
	source  io.Closer
}

func (r *dockerDecompressedReader) Close() error {
	var err error
	if r.decoder != nil {
		err = r.decoder.Close()
	}
	return errors.Join(err, r.source.Close())
}

// Use the registry client's compressed stream so its authentication, digest
// verification, and transport retries remain in place. Sniff actual bytes as
// the client does: old registries sometimes mislabel uncompressed layers.
func openDockerLayer(layer v1.Layer) (io.ReadCloser, error) {
	source, err := layer.Compressed()
	if err != nil {
		return nil, err
	}
	buffer := bufio.NewReaderSize(source, 32<<10)
	header, err := buffer.Peek(4)
	if err != nil && !errors.Is(err, io.EOF) {
		source.Close()
		return nil, err
	}
	result := &dockerDecompressedReader{Reader: buffer, source: source}
	switch {
	case len(header) >= 2 && header[0] == 0x1f && header[1] == 0x8b:
		decoder, err := fastgzip.NewReader(buffer)
		if err != nil {
			source.Close()
			return nil, err
		}
		result.Reader, result.decoder = decoder, decoder
	case len(header) >= 4 && header[0] == 0x28 && header[1] == 0xb5 && header[2] == 0x2f && header[3] == 0xfd:
		decoder, err := zstd.NewReader(buffer)
		if err != nil {
			source.Close()
			return nil, err
		}
		reader := decoder.IOReadCloser()
		result.Reader, result.decoder = reader, reader
	}
	return result, nil
}
