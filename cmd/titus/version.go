package main

import (
	"fmt"
	"runtime/debug"
	"strings"

	"github.com/spf13/cobra"
)

// version and commit are set at build time via
// -ldflags "-X main.version=... -X main.commit=..." (see the Makefile). When
// they are not set, they come from the Go build info: the module version and
// the VCS revision stamped by "go build" in a git checkout.
var (
	version = "dev"
	commit  = ""
)

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Show version information",
	Long:  "Display the version and git commit of Titus (Go port of NoseyParker)",
	RunE:  runVersion,
}

// versionString returns e.g. "v1.3.0 (commit 859b417)" or
// "v1.3.0 (commit 859b417, dirty)".
func versionString() string {
	v, c, dirty := version, commit, false
	if info, ok := debug.ReadBuildInfo(); ok {
		if v == "dev" && info.Main.Version != "" && info.Main.Version != "(devel)" {
			v = strings.TrimSuffix(info.Main.Version, "+dirty")
		}
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				if c == "" {
					c = s.Value
				}
			case "vcs.modified":
				dirty = s.Value == "true"
			}
		}
	}
	if strings.HasSuffix(c, "-dirty") {
		c, dirty = strings.TrimSuffix(c, "-dirty"), true
	}
	if len(c) > 7 {
		c = c[:7]
	}
	switch {
	case c == "":
		return v
	case dirty:
		return fmt.Sprintf("%s (commit %s, dirty)", v, c)
	default:
		return fmt.Sprintf("%s (commit %s)", v, c)
	}
}

func runVersion(cmd *cobra.Command, args []string) error {
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Titus %s (Go port of NoseyParker)\n", versionString())
	return nil
}
