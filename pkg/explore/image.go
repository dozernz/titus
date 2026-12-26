package explore

import (
	"regexp"
	"strings"

	"github.com/praetorian-inc/titus/pkg/types"
)

// dockerScheme starts the path of every location found in a Docker image.
const dockerScheme = "docker://"

// dockerMember matches the start of the part of a Docker location path that
// follows the image reference, as written by pkg/enum/docker*.go: a layer
// ("/sha256:<hex>"), an artifact blob, a platform manifest, or the image's own
// manifest or config.
var dockerMember = regexp.MustCompile(`/(?:(?:blobs/|manifests/)?sha(?:256|512):[0-9a-f]{64}|(?:manifest|config)\.json$)`)

// imageKey returns the facet key of the Docker image o was found in: the
// "docker://" scheme and the image name without its tag or digest, so every tag
// of an image shares one key. The scheme keeps the key distinct from a
// repository of the same name. It is "" for a location outside an image.
func imageKey(o types.Occurrence) string {
	if (o.Kind != "archive" && o.Kind != "extended") || !strings.HasPrefix(o.Path, dockerScheme) {
		return ""
	}
	loc := dockerMember.FindStringIndex(o.Path)
	if loc == nil {
		return ""
	}
	key := o.Path[:loc[0]]
	// A colon before the last slash is a registry port, not a tag.
	base := strings.LastIndexByte(key, '/') + 1
	if i := strings.IndexAny(key[base:], ":@"); i >= 0 {
		key = key[:base+i]
	}
	if len(key) <= len(dockerScheme) {
		return ""
	}
	return key
}
