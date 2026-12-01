package accessibility

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestResolve_PublicModeReturnsPublic(t *testing.T) {
	result := Resolve("public", "", "")
	assert.Equal(t, Public, result)
}

func TestResolve_PrivateModeReturnsPrivate(t *testing.T) {
	result := Resolve("private", "", "")
	assert.Equal(t, Private, result)
}

func TestResolve_CaseInsensitive(t *testing.T) {
	assert.Equal(t, Public, Resolve("PUBLIC", "", ""))
	assert.Equal(t, Private, Resolve("PRIVATE", "", ""))
}
