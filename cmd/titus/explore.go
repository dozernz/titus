package main

import (
	"fmt"
	"regexp"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/praetorian-inc/titus/pkg/explore"
	"github.com/spf13/cobra"
)

var (
	exploreDatastore    string
	exploreSince        string
	exploreExcludeRegex []string
)

var exploreCmd = &cobra.Command{
	Use:   "explore [datastore]",
	Short: "Interactively explore scan results",
	Long: `Launch an interactive TUI to browse findings from a scan datastore.

The datastore path can be provided as a positional argument or via --datastore.
If omitted, defaults to titus.ds in the current directory.

Features:
  - Three-pane layout: filters, findings table, match details
  - Faceted search by rule name, category, validation status, repository, and Docker image
  - Hide noisy rules (-) and container images (i), or right-click them in the filters
  - Hide false positives by regex (/ then re:REGEX, or --exclude-regex)
  - Accept/reject annotations with comments
  - Vi-style navigation (hjkl, Ctrl-f/b, g/G)
  - Source viewer for matched content
  - Sortable findings table`,
	Args: cobra.MaximumNArgs(1),
	RunE: runExplore,
}

func init() {
	exploreCmd.Flags().StringVar(&exploreDatastore, "datastore", "titus.ds", "Path to datastore directory or file")
	exploreCmd.Flags().StringVar(&exploreSince, "since", "", "Only show results from git commits on or after this date: YYYY, YYYY-MM or YYYY-MM-DD (UTC). Results without a commit date are kept")
	exploreCmd.Flags().StringArrayVar(&exploreExcludeRegex, "exclude-regex", nil, "Hide findings whose matched text, or the unbroken text right before it, fits this regex, e.g. \"(?i)sha(256|512)[-=:]\" (repeatable)")
}

func runExplore(cmd *cobra.Command, args []string) error {
	if len(args) == 1 {
		if cmd.Flags().Changed("datastore") {
			return fmt.Errorf("cannot specify both a positional datastore argument and --datastore flag")
		}
		exploreDatastore = args[0]
	}

	since, err := parseSinceDate(exploreSince)
	if err != nil {
		return err
	}
	for _, expr := range exploreExcludeRegex {
		if _, err := regexp.Compile(expr); err != nil {
			return fmt.Errorf("invalid --exclude-regex: %w", err)
		}
	}
	model, err := explore.NewWithOptions(exploreDatastore, explore.Options{Since: since, ExcludeRegexes: exploreExcludeRegex})
	if err != nil {
		return fmt.Errorf("loading datastore: %w", err)
	}
	defer func() { _ = model.Close() }()

	p := tea.NewProgram(model, tea.WithAltScreen(), tea.WithMouseCellMotion())
	if _, err := p.Run(); err != nil {
		return fmt.Errorf("running explore TUI: %w", err)
	}

	return nil
}

// parseSinceDate parses --since: YYYY, YYYY-MM or YYYY-MM-DD, in UTC. Empty means no limit.
func parseSinceDate(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{"2006", "2006-01", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid --since %q: use YYYY, YYYY-MM or YYYY-MM-DD", s)
}
