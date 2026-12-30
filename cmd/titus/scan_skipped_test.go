package main

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/praetorian-inc/titus/pkg/enum"
	"github.com/stretchr/testify/require"
)

func TestWarnSkippedImages(t *testing.T) {
	var out bytes.Buffer
	warnSkippedImages(&out, nil)
	require.Empty(t, out.String())
	var images []enum.DockerSkippedImage
	for i := range 52 {
		images = append(images, enum.DockerSkippedImage{Image: fmt.Sprintf("team/app:%d", i), Err: errors.New("bad\x1b[31m layer")})
	}
	warnSkippedImages(&out, images)
	require.Contains(t, out.String(), "52 image(s) could not be read")
	require.Contains(t, out.String(), "team/app:49")
	require.NotContains(t, out.String(), "team/app:50")
	require.Contains(t, out.String(), "and 2 more")
	require.NotContains(t, out.String(), "\x1b")
}

func TestOversizedLine(t *testing.T) {
	require.Empty(t, oversizedLine(0, 100))
	require.Equal(t, "Skipped 3 file(s) larger than --max-file-size (100 B)\n", oversizedLine(3, 100))
}
