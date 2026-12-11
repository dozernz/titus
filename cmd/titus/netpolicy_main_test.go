package main

import (
	"os"
	"testing"

	"github.com/praetorian-inc/titus/pkg/netpolicy"
)

// TestMain turns network access on (TITUS_ONLINE=1) for this package's
// tests: many exercise --validate, --score-scope, --url and Docker listings
// against loopback test servers. The root command resets the --online flag
// state on every run, so the environment variable is what persists. Tests of
// the offline default clear it with t.Setenv(netpolicy.EnvVar, "").
func TestMain(m *testing.M) {
	_ = os.Setenv(netpolicy.EnvVar, "1")
	os.Exit(m.Run())
}
