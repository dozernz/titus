package enum

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"testing"

	fastgzip "github.com/klauspost/compress/gzip"
)

func benchmarkScanBinary(b *testing.B) []byte {
	b.Helper()
	name, err := os.Executable()
	if err != nil {
		b.Fatal(err)
	}
	f, err := os.Open(name)
	if err != nil {
		b.Fatal(err)
	}
	defer f.Close()
	content, err := io.ReadAll(io.LimitReader(f, 8<<20))
	if err != nil {
		b.Fatal(err)
	}
	return content
}

func BenchmarkDockerGzip(b *testing.B) {
	for name, content := range map[string][]byte{"binary": benchmarkScanBinary(b), "mixed": bytes.Repeat([]byte("\x00\xff\x17\x00synthetic_narrow_string\x00\x00w\x00i\x00d\x00e\x00\xff\x00"), 25000)} {
		var compressed bytes.Buffer
		writer := gzip.NewWriter(&compressed)
		_, err := writer.Write(content)
		if err != nil {
			b.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			b.Fatal(err)
		}
		for decoder, open := range map[string]func(io.Reader) (io.ReadCloser, error){"stdlib": func(r io.Reader) (io.ReadCloser, error) { return gzip.NewReader(r) }, "klauspost": func(r io.Reader) (io.ReadCloser, error) { return fastgzip.NewReader(r) }} {
			b.Run(name+"/"+decoder, func(b *testing.B) {
				// The tar scanner calls Read directly. Avoid io.Copy's optional
				// WriterTo fast path so both decoders use the production access pattern.
				buffer := make([]byte, 32<<10)
				b.SetBytes(int64(len(content)))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					r, err := open(bytes.NewReader(compressed.Bytes()))
					if err != nil {
						b.Fatal(err)
					}
					total := 0
					for {
						n, err := r.Read(buffer)
						total += n
						if err == io.EOF {
							break
						}
						if err != nil {
							b.Fatal(err)
						}
					}
					if total != len(content) {
						b.Fatalf("decoded %d bytes, want %d", total, len(content))
					}
					if err := r.Close(); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func BenchmarkBinaryStringImplementations(b *testing.B) {
	for name, content := range map[string][]byte{"binary": benchmarkScanBinary(b), "mixed": bytes.Repeat([]byte("\x00\xff\x17\x00synthetic_narrow_string\x00\x00w\x00i\x00d\x00e\x00\xff\x00"), 25000)} {
		for implementation, extract := range map[string]func([]byte, *extractState) []ExtractedContent{"reference": extractBinaryStringsReference, "current": extractBinaryStrings} {
			b.Run(name+"/"+implementation, func(b *testing.B) {
				limits := DefaultExtractionLimits()
				limits.ExperimentalBinaryScan = true
				b.SetBytes(int64(len(content)))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					extract(content, &extractState{limits: limits})
				}
			})
		}
	}
}
