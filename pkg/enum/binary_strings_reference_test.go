package enum

func referencePrintableASCII(b byte) bool { return b >= 0x20 && b <= 0x7e || b == 9 }

// Frozen reference for coverage-preserving optimization tests and benchmarks.
func extractBinaryStringsReference(content []byte, state *extractState) []ExtractedContent {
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
		if !referencePrintableASCII(content[start]) {
			start++
			continue
		}
		end := start + 1
		for end < len(content) && referencePrintableASCII(content[end]) {
			end++
		}
		if end-start >= minLength && int64(len(text))+int64(end-start)+1 <= limit {
			text = append(text, content[start:end]...)
			text = append(text, '\n')
		}
		start = end
	}

	// In the ASCII range both UTF-16LE and UTF-16BE contain alternating
	// printable and zero bytes. Scan the entire run once, independent of
	// alignment and byte order.
	for start := 0; start+2 < len(content); {
		if !referencePrintableASCII(content[start]) || content[start+1] != 0 || !referencePrintableASCII(content[start+2]) {
			start++
			continue
		}
		end := start + 2
		for end+2 < len(content) && content[end+1] == 0 && referencePrintableASCII(content[end+2]) {
			end += 2
		}
		length := (end-start)/2 + 1
		if length >= minLength && int64(len(text))+int64(length)+1 <= limit {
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
