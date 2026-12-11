package validator

import (
	"os"
	"testing"

	"github.com/praetorian-inc/titus/pkg/netpolicy"
)

// TestMain turns network access on for this package's tests: the engine
// refuses to validate while offline.
// They only reach loopback test servers, replayed cassettes or local git
// repositories. Tests of the offline default call netpolicy.SetOnline(false).
func TestMain(m *testing.M) {
	netpolicy.SetOnline(true)
	os.Exit(m.Run())
}
