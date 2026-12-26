package enum

import (
	"bytes"
	"encoding/binary"
)

func isCompiledBinary(ext string, content []byte) bool {
	switch ext {
	case ".dll", ".exe", ".sys", ".ocx", ".cpl", ".scr", ".drv", ".efi", ".lib", ".obj", ".pdb",
		".so", ".a", ".o", ".dylib", ".mui", ".node", ".pyd":
		return true
	}
	if len(content) >= 64 && bytes.HasPrefix(content, []byte("MZ")) {
		offset := uint64(binary.LittleEndian.Uint32(content[0x3c:0x40]))
		return offset <= uint64(len(content)-4) && bytes.Equal(content[offset:offset+4], []byte("PE\x00\x00"))
	}
	return bytes.HasPrefix(content, []byte("\x7fELF"))
}

func textContentForExtraction(content []byte, ext string, limits ExtractionLimits) ([]byte, bool) {
	if limits.ExperimentalBinaryScan && isCompiledBinary(ext, content) {
		return content, false
	}
	return textContent(content)
}

func printableASCII(b byte) bool {
	return b >= 0x20 && b <= 0x7e || b == '\t'
}

// extractBinaryStrings collects printable strings in a single text blob per
// binary, keeping matcher invocations independent of the number of strings.
// UTF-16 strings in the ASCII range are recognized at either byte alignment.
func extractBinaryStrings(content []byte, state *extractState) []ExtractedContent {
	if state.limits.MaxSize > 0 && int64(len(content)) > state.limits.MaxSize {
		return nil
	}
	limit := state.limits.MaxSize
	if limit <= 0 {
		limit = int64(len(content))
	}
	if state.limits.MaxTotal > 0 {
		limit = min(limit, state.limits.MaxTotal-state.total)
	}
	if limit <= 0 {
		return nil
	}
	const minLength = 4
	var text []byte

	// Contiguous narrow strings.
	for start := 0; start < len(content); {
		if !printableASCII(content[start]) {
			start++
			continue
		}
		end := start + 1
		for end < len(content) && printableASCII(content[end]) {
			end++
		}
		if end-start >= minLength && int64(len(text))+int64(end-start)+1 <= limit {
			if text == nil {
				text = make([]byte, 0, min(len(content)/8, int(min(limit, 64<<10))))
			}
			text = append(text, content[start:end]...)
			text = append(text, '\n')
		}
		start = end
	}

	// In the ASCII range both UTF-16LE and UTF-16BE contain alternating
	// printable and zero bytes. Scan the entire run once, independent of
	// alignment and byte order.
	for start := 0; start+2 < len(content); {
		// Skip narrow-string spans in one search. Zero-heavy binary data
		// and actual wide strings retain the cheap byte-by-byte path.
		if printableASCII(content[start]) && content[start+1] != 0 {
			zero := bytes.IndexByte(content[start+2:], 0)
			if zero < 0 {
				break
			}
			start += zero + 1
			if start+2 >= len(content) {
				break
			}
		}
		if !printableASCII(content[start]) || content[start+1] != 0 || !printableASCII(content[start+2]) {
			start++
			continue
		}
		end := start + 2
		for end+2 < len(content) && content[end+1] == 0 && printableASCII(content[end+2]) {
			end += 2
		}
		length := (end-start)/2 + 1
		if length >= minLength && int64(len(text))+int64(length)+1 <= limit {
			if text == nil {
				text = make([]byte, 0, min(len(content)/8, int(min(limit, 64<<10))))
			}
			for offset := start; offset <= end; offset += 2 {
				text = append(text, content[offset])
			}
			text = append(text, '\n')
		}
		start = end + 1
	}

	if len(text) == 0 {
		return nil
	}
	state.total += int64(len(text))
	return []ExtractedContent{{Name: "strings", Content: text}}
}
