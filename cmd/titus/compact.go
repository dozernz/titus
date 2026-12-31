package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/praetorian-inc/titus/pkg/store"
	"github.com/spf13/cobra"
)

var compactDatastore string

var compactCmd = &cobra.Command{
	Use:   "compact [datastore]",
	Short: "Shrink a datastore written by an older version",
	Long: `Convert the container image locations of a datastore to the smaller layout
that scans write now, then return unused space to the disk.

No finding, match, location or scan history is removed. Datastores work without
this step, and new scans use the smaller layout either way. Versions of Titus
from before this layout do not show image locations of a converted datastore.

Stop scans of the datastore first. Shrinking needs free disk space of about the
size of the datastore. Interrupting is safe; run the command again to finish.`,
	Args: cobra.MaximumNArgs(1),
	RunE: runCompact,
}

func init() {
	compactCmd.Flags().StringVar(&compactDatastore, "datastore", "titus.ds", "Path to datastore directory or file")
}

func runCompact(cmd *cobra.Command, args []string) error {
	path := compactDatastore
	if len(args) == 1 {
		if cmd.Flags().Changed("datastore") {
			return fmt.Errorf("cannot specify both a positional datastore argument and --datastore flag")
		}
		path = args[0]
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("datastore not found: %s", path)
	}
	if info.IsDir() {
		path = filepath.Join(path, "datastore.db")
	}
	before, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("datastore not found: %s", path)
	}
	s, err := store.NewSQLite(path)
	if err != nil {
		return fmt.Errorf("opening datastore: %w", err)
	}
	defer func() { _ = s.Close() }()
	moved, err := s.Compact(func(done, total int64) {
		fmt.Fprintf(os.Stderr, "Converted %d/%d image locations\n", done, total)
	})
	if err != nil {
		return err
	}
	after, err := os.Stat(path)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Converted %d image locations; datastore size %.1f MB, was %.1f MB\n", moved, float64(after.Size())/1e6, float64(before.Size())/1e6)
	return err
}
