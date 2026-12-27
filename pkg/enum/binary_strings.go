package enum

import (
	"bytes"
	"encoding/binary"
	"math/bits"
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

// classifyBytes reports which of the 64 bytes at offset are printable and which
// are zero, one bit per byte. Bytes past the end are neither.
func classifyBytes(content []byte, offset int) (printable, zero uint64) {
	const (
		ones = 0x0101010101010101
		high = 0x80 * ones
		// Multiplying gathers the top bit of each byte into the top byte.
		gather = 0x0002040810204081
	)
	var padded [64]byte
	var block []byte
	if offset+64 <= len(content) {
		block = content[offset : offset+64]
	} else {
		if offset >= len(content) {
			return 0, 0
		}
		n := copy(padded[:], content[offset:])
		for i := n; i < len(padded); i++ {
			padded[i] = 0xff
		}
		block = padded[:]
	}
	for i := 0; i < 64; i += 8 {
		word := binary.LittleEndian.Uint64(block[i : i+8])
		// Adding to the low seven bits never carries into the next byte.
		low := word &^ high
		text := (low + 0x60*ones) &^ (low + ones) // 0x20 to 0x7e
		text |= ^((low ^ '\t'*ones) + 0x7f*ones)  // tab
		text = text &^ word & high                // not 0x80 and above
		null := ^((low + 0x7f*ones) | word) & high
		printable |= (text * gather >> 56) << i
		zero |= (null * gather >> 56) << i
	}
	return printable, zero
}

// shiftIn returns bits n and up of a mask, followed by the next block's.
func shiftIn(mask, next uint64, n uint) uint64 {
	return mask>>n | next<<(64-n)
}

// clearBelow drops the first n positions of a mask.
func clearBelow(mask uint64, n int) uint64 {
	if n <= 0 {
		return mask
	}
	return mask &^ (1<<uint(n) - 1)
}

// wideStringStarts finds four printable bytes separated by zero bytes.
func wideStringStarts(printable, zero, nextPrintable, nextZero uint64) uint64 {
	starts := printable & shiftIn(printable, nextPrintable, 2)
	starts &= shiftIn(printable, nextPrintable, 4) & shiftIn(printable, nextPrintable, 6)
	return starts & shiftIn(zero, nextZero, 1) & shiftIn(zero, nextZero, 3) & shiftIn(zero, nextZero, 5)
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

	reserve := func() {
		if text == nil {
			text = make([]byte, 0, min(len(content)/8, int(min(limit, 64<<10))))
		}
	}

	// Most of a binary is not text, so classify 64 bytes at a time and look
	// only at positions where a string of minLength starts. Contiguous narrow
	// strings come first.
	firstWide := -1
	printable, zero := classifyBytes(content, 0)
	for base, end := 0, 0; base < len(content); base += 64 {
		nextPrintable, nextZero := classifyBytes(content, base+64)
		if firstWide < 0 && wideStringStarts(printable, zero, nextPrintable, nextZero) != 0 {
			firstWide = base
		}
		starts := printable & shiftIn(printable, nextPrintable, 1)
		starts &= shiftIn(printable, nextPrintable, 2) & shiftIn(printable, nextPrintable, 3)
		for starts = clearBelow(starts, end-base); starts != 0; starts = clearBelow(starts, end-base) {
			start := base + bits.TrailingZeros64(starts)
			end = start + minLength
			for end < len(content) && printableASCII(content[end]) {
				end++
			}
			if int64(len(text))+int64(end-start)+1 <= limit {
				reserve()
				text = append(text, content[start:end]...)
				text = append(text, '\n')
			}
		}
		printable, zero = nextPrintable, nextZero
	}

	// In the ASCII range both UTF-16LE and UTF-16BE contain alternating
	// printable and zero bytes. Scan the entire run once, independent of
	// alignment and byte order.
	if firstWide >= 0 {
		printable, zero = classifyBytes(content, firstWide)
		for base, next := firstWide, 0; base < len(content); base += 64 {
			nextPrintable, nextZero := classifyBytes(content, base+64)
			starts := wideStringStarts(printable, zero, nextPrintable, nextZero)
			for starts = clearBelow(starts, next-base); starts != 0; starts = clearBelow(starts, next-base) {
				start := base + bits.TrailingZeros64(starts)
				end := start + 2*(minLength-1)
				for end+2 < len(content) && content[end+1] == 0 && printableASCII(content[end+2]) {
					end += 2
				}
				if int64(len(text))+int64((end-start)/2+1)+1 <= limit {
					reserve()
					for offset := start; offset <= end; offset += 2 {
						text = append(text, content[offset])
					}
					text = append(text, '\n')
				}
				next = end + 1
			}
			printable, zero = nextPrintable, nextZero
		}
	}

	if len(text) == 0 {
		return nil
	}
	state.total += int64(len(text))
	return []ExtractedContent{{Name: "strings", Content: text}}
}
