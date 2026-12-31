package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/praetorian-inc/titus/pkg/datastore"
	"github.com/praetorian-inc/titus/pkg/enum"
	"github.com/praetorian-inc/titus/pkg/scanner"
	"github.com/praetorian-inc/titus/pkg/serve"
	"github.com/praetorian-inc/titus/pkg/validator"
	"github.com/spf13/cobra"
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Run as streaming server for Burp extension integration",
	Long: `Run Titus as a long-lived streaming server that accepts scan requests
via stdin and outputs findings via stdout using NDJSON format.

This mode is designed for integration with the Burp Suite extension and
other tools. The process loads rules once at startup and processes requests
until stdin closes, a close request arrives, or SIGTERM is received.

Requests that carry an "id" run concurrently (up to --workers) and their
responses echo it; requests without one are handled in order. scan_path
requests with an id scan a local file, directory or (with "git":true) git
repository using the extraction, ignore and size flags below. See the serve
protocol section of the README.

With --datastore PATH every blob with matches (of every request type) is
also recorded, with its matches, findings and provenance, in a datastore like
the one "titus scan --output PATH" writes (--datastore-all-blobs keeps blobs
without matches too, as scan does), so "titus explore PATH" and "titus
report PATH" work on it. A request may carry a "provenance" JSON object
(for example {"source":"...","path":"...","url":"..."}), stored as extended
provenance on every blob it scanned. Opening an existing datastore appends
to it. The datastore is local: nothing is sent over the network.`,
	RunE: runServe,
}

var (
	serveRulesPath         string
	serveRulesInclude      string
	serveRulesExclude      string
	serveRulesAdd          string
	serveRuleset           string
	serveIncludeNoisy      bool
	serveWorkers           int
	serveDatastore         string
	serveStoreBlobs        bool
	serveDatastoreAllBlobs bool

	serveMaxFileSize     int64
	serveExtract         extensionsValue = "all"
	serveBinaryScan      bool
	serveExtractMaxSize  string
	serveExtractMaxTotal string
	serveExtractMaxDepth int
	serveIgnoreFile      string
)

// serveEnumFlags are serve's file and extraction flags (shared with scan),
// used by scan_path requests.
var serveEnumFlags = enumFlags{
	maxFileSize: &serveMaxFileSize,
	extract:     &serveExtract,
	binary:      &serveBinaryScan,
	maxSize:     &serveExtractMaxSize,
	maxTotal:    &serveExtractMaxTotal,
	maxDepth:    &serveExtractMaxDepth,
	ignore:      &serveIgnoreFile,
}

func init() {
	serveCmd.Flags().StringVar(&serveRulesPath, "rules", "", "Path to custom rules file or directory")
	serveCmd.Flags().StringVar(&serveRulesInclude, "rules-include", "", "Include rules matching regex pattern (comma-separated)")
	serveCmd.Flags().StringVar(&serveRulesExclude, "rules-exclude", "", "Exclude rules matching regex pattern (comma-separated)")
	serveCmd.Flags().StringVar(&serveRulesAdd, "rules-add", "", rulesAddUsage)
	serveCmd.Flags().StringVar(&serveRuleset, "ruleset", "all", "Ruleset to use: default, np.assets, np.hashes, all (all = no filtering)")
	serveCmd.Flags().BoolVar(&serveIncludeNoisy, "include-noisy", true, "Enable rules marked noisy: true (high false-positive rate)")
	serveCmd.Flags().IntVar(&serveWorkers, "workers", runtime.NumCPU(), "Number of requests with an id processed concurrently, and of parallel scan workers")
	serveCmd.Flags().Lookup("workers").DefValue = "NumCPU"
	serveCmd.Flags().StringVar(&serveDatastore, "datastore", "", "Record every blob with matches, its matches and provenance in this datastore directory (readable with 'titus explore' and 'titus report'); default: none")
	serveCmd.Flags().BoolVar(&serveStoreBlobs, "store-blobs", false, "With --datastore, also keep the content of every recorded blob in its blobs/ directory")
	serveCmd.Flags().BoolVar(&serveDatastoreAllBlobs, "datastore-all-blobs", false, "With --datastore, also record blobs without matches and their provenance (as titus scan does; the datastore grows with everything scanned)")
	serveEnumFlags.register(serveCmd.Flags())
	rootCmd.AddCommand(serveCmd)
}

func runServe(cmd *cobra.Command, args []string) error {
	pathConfig, err := serveEnumFlags.config("", enum.DefaultExtractionLimits().SQLiteRowLimit, serveWorkers)
	if err != nil {
		return err
	}

	rules, err := loadRules(serveRulesPath, serveRulesInclude, serveRulesExclude, serveRulesAdd, serveRuleset, serveIncludeNoisy)
	if err != nil {
		return fmt.Errorf("loading rules: %w", err)
	}

	core, err := scanner.NewCoreWithRules(rules, nil, func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, format, args...)
	})
	if err != nil {
		return err
	}
	defer core.Close()

	var recorder *serve.Recorder
	if serveDatastore != "" {
		s, ds, err := openScanStore(serveDatastore, serveStoreBlobs)
		if err != nil {
			return err
		}
		if ds != nil {
			defer ds.Close()
		} else {
			defer s.Close()
		}
		scorer, err := buildScoringEngine()
		if err != nil {
			return fmt.Errorf("initializing scoring engine: %w", err)
		}
		var blobs *datastore.BlobStore
		if ds != nil {
			blobs = ds.BlobStore
		}
		recorder, err = serve.NewRecorder(s, blobs, rules, scorer, func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, format, args...)
		})
		if err != nil {
			return err
		}
		recorder.SetAllBlobs(serveDatastoreAllBlobs)
	} else if serveStoreBlobs || serveDatastoreAllBlobs {
		return fmt.Errorf("--store-blobs and --datastore-all-blobs need --datastore")
	}

	// Set up signal handling
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGTERM, syscall.SIGINT)

	go func() {
		<-sigChan
		cancel()
	}()

	// Create and run server
	srv := serve.NewServer(core, cmd.InOrStdin(), cmd.OutOrStdout())
	srv.SetOptions(serve.Options{Workers: serveWorkers, PathConfig: pathConfig, Recorder: recorder})
	srv.SetValidator(initServeValidators())
	return srv.Run(ctx)
}

func initServeValidators() *validator.Engine {
	var validators []validator.Validator

	// Add Go validators
	validators = append(validators, validator.NewAWSValidator())
	validators = append(validators, validator.NewSauceLabsValidator())
	validators = append(validators, validator.NewTwilioValidator())
	validators = append(validators, validator.NewAzureStorageValidator())
	validators = append(validators, validator.NewPostgresValidator())

	// Add embedded YAML validators
	embedded, err := validator.LoadEmbeddedValidators()
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: failed to load embedded validators: %v\n", err)
	} else {
		validators = append(validators, embedded...)
	}

	return validator.NewEngine(4, validators...)
}
