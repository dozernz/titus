package enum

import (
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/require"
)

// Dense mixes of text, zero, and boundary bytes put strings across every
// 64-byte block boundary, and small limits drop some of them.
func TestExtractBinaryStringsRandomEquivalence(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	for _, alphabet := range []string{"a\x00", "aa\x00", "ab\x00\xff", "\t ~\x7f\x1f\x80\x00", "aaaaaaaaaaaa\x00\x01"} {
		for i := range 20000 {
			content := make([]byte, random.IntN(300))
			for j := range content {
				content[j] = alphabet[random.IntN(len(alphabet))]
			}
			var limits ExtractionLimits
			if i%2 == 0 {
				limits.MaxTotal = int64(random.IntN(100))
			}
			want := extractBinaryStringsReference(content, &extractState{limits: limits})
			got := extractBinaryStrings(content, &extractState{limits: limits})
			require.Equal(t, want, got, "%q", content)
		}
	}
	for b := range 256 {
		printable, zero := classifyBytes([]byte{byte(b)}, 0)
		require.Equal(t, printableASCII(byte(b)), printable == 1, b)
		require.Equal(t, b == 0, zero == 1, b)
	}
}
