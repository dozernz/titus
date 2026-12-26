package enum

import (
	"bytes"
	"math/rand"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBinaryStringExtractionEquivalent(t *testing.T) {
	// Cross buffer-growth boundaries and fill the total-byte budget exactly.
	large := bytes.Repeat([]byte("\x00\xffnarrow_text\x00w\x00i\x00d\x00e\x00"), 100000)
	for _, budget := range []int64{65535, 65536, 65537, 1 << 20, 10 << 20} {
		limits := DefaultExtractionLimits()
		limits.MaxTotal = budget
		oldState, newState := &extractState{limits: limits}, &extractState{limits: limits}
		require.Equal(t, extractBinaryStringsReference(large, oldState), extractBinaryStrings(large, newState))
		require.Equal(t, oldState.total, newState.total)
	}
	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 2000; i++ {
		content := make([]byte, rng.Intn(4096))
		_, _ = rng.Read(content)
		// Vary candidate density, alignment, and long ASCII/UTF-16 runs.
		if i%3 == 0 {
			for j := range content {
				content[j] &= 0x7f
			}
		}
		if i%5 == 0 {
			for j := 1; j < len(content); j += 2 {
				content[j] = 0
			}
		}
		if i%7 == 0 {
			content = bytes.Repeat([]byte("\x00\xffabc\x00abcdef\x00w\x00i\x00d\x00e\x00\x00"), i%30)
		}
		limits := DefaultExtractionLimits()
		if i%2 == 0 {
			limits.MaxSize = int64(rng.Intn(5000))
		}
		limits.MaxTotal = int64(rng.Intn(4096))
		total := int64(rng.Intn(512))
		oldState, newState := &extractState{limits: limits, total: total}, &extractState{limits: limits, total: total}
		want := extractBinaryStringsReference(content, oldState)
		got := extractBinaryStrings(content, newState)
		require.Equal(t, want, got, "case %d", i)
		require.Equal(t, oldState.total, newState.total, "budget case %d", i)
	}
}

func FuzzBinaryStringExtractionEquivalent(f *testing.F) {
	f.Add([]byte("text\x00t\x00e\x00x\x00t\x00"), uint16(64), uint16(0))
	f.Add([]byte{0, 0xff, 0, 0xff}, uint16(1), uint16(4))
	f.Fuzz(func(t *testing.T, content []byte, budget, used uint16) {
		limits := ExtractionLimits{MaxSize: int64(len(content) + 1), MaxTotal: int64(budget)}
		oldState, newState := &extractState{limits: limits, total: int64(used)}, &extractState{limits: limits, total: int64(used)}
		require.Equal(t, extractBinaryStringsReference(content, oldState), extractBinaryStrings(content, newState))
		require.Equal(t, oldState.total, newState.total)
	})
}
