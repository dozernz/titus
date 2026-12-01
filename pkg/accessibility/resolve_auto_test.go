package accessibility

import (
	"net/http"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type rejectTransport struct{ t *testing.T }

func (r rejectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.t.Fatalf("accessibility must not make an HTTP request: %s", req.URL)
	return nil, nil
}

func TestResolve_LocalOnly(t *testing.T) {
	previous := http.DefaultTransport
	http.DefaultTransport = rejectTransport{t}
	t.Cleanup(func() { http.DefaultTransport = previous })
	for _, host := range []string{"github.com", "gitlab.com", "bitbucket.org", "example.invalid"} {
		dir := t.TempDir()
		if _, err := exec.LookPath("git"); err != nil {
			t.Skip("git is not installed")
		}
		out, err := exec.Command("git", "init", "-q", dir).CombinedOutput()
		require.NoError(t, err, string(out))
		out, err = exec.Command("git", "-C", dir, "remote", "add", "origin", "https://"+host+"/owner/repo.git").CombinedOutput()
		require.NoError(t, err, string(out))
		for _, mode := range []string{"", "auto", "private", "AUTO", "unknown"} {
			assert.Equal(t, Private, Resolve(mode, dir, "unused-token"))
		}
		assert.Equal(t, Public, Resolve("public", dir, "unused-token"))
	}
}
