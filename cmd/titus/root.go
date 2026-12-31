package main

import (
	"net/http"
	"strings"

	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/spf13/cobra"

	"github.com/praetorian-inc/titus/pkg/netpolicy"
	"github.com/praetorian-inc/titus/pkg/types"
)

var (
	verbose bool
	quiet   bool
	online  bool
)

// networkAnnotation marks a command whose every run needs the network (enum,
// analyze and the hidden enum aliases). Its subcommands inherit the mark.
const networkAnnotation = "titus.network"

func needsNetwork() map[string]string { return map[string]string{networkAnnotation: "required"} }

var rootCmd = &cobra.Command{
	Use:   "titus",
	Short: "Titus - Go port of NoseyParker secrets scanner",
	Long: `Titus is a fast secrets scanner that finds credentials in code, files, and git history.
It uses regex-based detection rules to identify sensitive data like API keys, passwords, and tokens.`,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		netpolicy.SetOnline(online)
		for c := cmd; c != nil; c = c.Parent() {
			if c.Annotations[networkAnnotation] != "" {
				if err := netpolicy.Require(cmd.CommandPath()); err != nil {
					return err
				}
				break
			}
		}
		if !quiet {
			printBanner()
		}
		return nil
	},
}

func init() {
	// Defence in depth behind the Require checks: the shared HTTP transports
	// refuse to dial (except loopback) while offline. ggcr's registry
	// transport does not share http.DefaultTransport's dialer, so it is
	// guarded separately.
	netpolicy.GuardDefaultTransport()
	if t, ok := remote.DefaultTransport.(*http.Transport); ok {
		netpolicy.GuardTransport(t)
	}

	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "Verbose output")
	rootCmd.PersistentFlags().BoolVarP(&quiet, "quiet", "q", false, "Quiet mode (errors only)")
	rootCmd.PersistentFlags().BoolVar(&online, "online", false, "Allow network access (validation, dynamic scoring, remote targets, enum); also TITUS_ONLINE=1. Offline by default")

	rootCmd.Version = versionString()
	rootCmd.SetVersionTemplate("Titus {{.Version}} (Go port of NoseyParker)\n")

	// Add subcommands
	rootCmd.AddCommand(analyzeCmd)
	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(enumCmd)
	rootCmd.AddCommand(rulesCmd)
	rootCmd.AddCommand(reportCmd)
	rootCmd.AddCommand(versionCmd)
	rootCmd.AddCommand(exploreCmd)
	rootCmd.AddCommand(compactCmd)
}

// Execute runs the root command. Cobra's own error print is silenced and
// replaced by reportError, which sanitizes the message.
func Execute() error {
	rootCmd.SilenceErrors = true
	rootCmd.SilenceUsage = true
	cmd, err := rootCmd.ExecuteC()
	if err != nil {
		reportError(cmd, err)
	}
	return err
}

// reportError prints err the way cobra does, but passes the message through
// types.SanitizeDisplay: an error can carry repository bytes, such as a path
// read from a .git file or a commondir file, and control bytes in it must
// reach the terminal escaped, not raw (O3). The error value is unchanged.
// Cobra prints its help hint only when the command lookup fails, and the
// usage after any other error, a flag error on a group included (R6-2).
func reportError(cmd *cobra.Command, err error) {
	cmd.PrintErrln(cmd.ErrPrefix(), types.SanitizeDisplay(err.Error()))
	if isLookupError(cmd, err) {
		cmd.PrintErrf("Run '%v --help' for usage.\n", cmd.CommandPath())
		return
	}
	cmd.Println(cmd.UsageString())
}

// isLookupError reports whether err came from cobra's command lookup. Find
// fails only in legacyArgs, for the root command with no Args validator,
// and that error is the only one cobra words "unknown command"; a flag error
// on the same command never is (R6-2).
func isLookupError(cmd *cobra.Command, err error) bool {
	return !cmd.HasParent() && cmd.Args == nil && strings.HasPrefix(err.Error(), "unknown command ")
}
