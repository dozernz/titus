package enum

import (
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/ulikunitz/xz"
)

// Magic numbers of the archive formats recognised by content.
var (
	zipMagic      = []byte("PK\x03\x04")
	zipEmptyMagic = []byte("PK\x05\x06")
	gzipMagic     = []byte{0x1f, 0x8b, 0x08}
	sevenZipMagic = []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}
	xzMagic       = []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}
)

// isTarHeader reports whether b starts with a POSIX (ustar) or GNU tar header.
func isTarHeader(b []byte) bool {
	return len(b) >= 262 && bytes.Equal(b[257:262], []byte("ustar"))
}

// sniffArchiveExt identifies an archive by its magic bytes and returns the
// extension extraction uses for that format (".zip", ".tar.gz", ".gz",
// ".tar", ".7z", ".bz2", ".xz"), or "" when content is not a recognised
// archive. A gzip stream holding a tar archive is reported as ".tar.gz".
func sniffArchiveExt(content []byte) string {
	switch {
	case bytes.HasPrefix(content, zipMagic), bytes.HasPrefix(content, zipEmptyMagic):
		return ".zip"
	case bytes.HasPrefix(content, gzipMagic):
		if gzr, err := gzip.NewReader(bytes.NewReader(content)); err == nil {
			head := make([]byte, 512)
			n, _ := io.ReadFull(gzr, head)
			_ = gzr.Close()
			if isTarHeader(head[:n]) {
				return ".tar.gz"
			}
		}
		return ".gz"
	case bytes.HasPrefix(content, sevenZipMagic):
		return ".7z"
	case bytes.HasPrefix(content, xzMagic):
		return ".xz"
	case len(content) > 4 && string(content[:3]) == "BZh" && content[3] >= '1' && content[3] <= '9':
		return ".bz2"
	case isTarHeader(content):
		return ".tar"
	}
	return ""
}

// archiveExt returns ext when extraction supports it by name, and otherwise
// the archive format sniffed from content ("" when content is not one).
func archiveExt(ext string, content []byte) string {
	if isExtractable(ext) {
		return ext
	}
	return sniffArchiveExt(content)
}

// nestedExtractable reports whether an archive member is extracted
// recursively: an extractable extension, an archive recognised by its magic
// bytes, or (with experimental binary scanning) a compiled binary.
func nestedExtractable(ext string, data []byte, limits ExtractionLimits) bool {
	return archiveExt(ext, data) != "" || (limits.ExperimentalBinaryScan && isCompiledBinary(ext, data))
}

// nestedResults names the entries extracted from the nested archive member
// as "member:entry" and records each level in Members.
func nestedResults(member string, nested []ExtractedContent) []ExtractedContent {
	out := make([]ExtractedContent, 0, len(nested))
	for _, n := range nested {
		out = append(out, ExtractedContent{
			Name:    member + ":" + n.Name,
			Content: n.Content,
			Members: append([]string{member}, n.Levels()...),
		})
	}
	return out
}

// extractCompressed decompresses a single bzip2 or xz stream. Like a gzip
// file, the payload is extracted again when it is an archive itself (by name
// or by content), and is otherwise returned as one text entry.
func extractCompressed(path, ext string, content []byte, state *extractState) ([]ExtractedContent, error) {
	var r io.Reader
	switch ext {
	case ".bz2":
		r = bzip2.NewReader(bytes.NewReader(content))
	case ".xz":
		xr, err := xz.NewReader(bytes.NewReader(content))
		if err != nil {
			return nil, fmt.Errorf("failed to open xz: %w", err)
		}
		r = xr
	default:
		return nil, fmt.Errorf("unsupported compression: %s", ext)
	}
	data, err := io.ReadAll(io.LimitReader(r, state.limits.MaxSize+1))
	if err != nil {
		return nil, fmt.Errorf("failed to decompress %s: %w", ext, err)
	}
	if int64(len(data)) > state.limits.MaxSize || state.total+int64(len(data)) > state.limits.MaxTotal {
		return nil, nil
	}
	state.total += int64(len(data))

	// "logs.tar.bz2" holds "logs.tar"; a stream without the suffix in its
	// name holds "content".
	name := filepath.Base(path)
	if strings.HasSuffix(strings.ToLower(name), ext) && len(name) > len(ext) {
		name = name[:len(name)-len(ext)]
	} else {
		name = "content"
	}

	if nestedExtractable(getExtension(name), data, state.limits) {
		nestedState := &extractState{depth: state.depth + 1, total: state.total, limits: state.limits}
		nested, err := extractWithState(name, data, nestedState)
		state.total = nestedState.total
		if err == nil {
			return nestedResults(name, nested), nil
		}
	}
	data, isText := extractedText(data, state.limits)
	if !isText {
		return nil, nil
	}
	return []ExtractedContent{{Name: name, Content: data}}, nil
}
