package main

import (
	"fmt"

	"github.com/spf13/pflag"

	"github.com/praetorian-inc/titus/pkg/enum"
)

// enumFlags are the file, archive extraction and size options that scan and
// serve share. Each command points them at its own variables.
type enumFlags struct {
	maxFileSize *int64
	extract     *extensionsValue
	binary      *bool
	maxSize     *string
	maxTotal    *string
	maxDepth    *int
	ignore      *string
}

// register adds the shared flags to fs.
func (f enumFlags) register(fs *pflag.FlagSet) {
	fs.Int64Var(f.maxFileSize, "max-file-size", 10*1024*1024, "Maximum file size to scan (bytes)")
	fs.Var(f.extract, "extract", "Extract text from binary files (extensions: xlsx,docx,pdf,zip or 'all')")
	fs.BoolVar(f.binary, "experimental-binary-scan", false, "Extract printable strings from compiled binaries and decode UTF-16 inside extracted archives")
	fs.StringVar(f.maxSize, "extract-max-size", "10MB", "Max uncompressed size per extracted file")
	fs.StringVar(f.maxTotal, "extract-max-total", "100MB", "Max total bytes to extract from one archive")
	fs.IntVar(f.maxDepth, "extract-max-depth", 5, "Max nested archive depth")
	fs.StringVar(f.ignore, "ignore", "", "Path to gitignore-style ignore file (replaces built-in defaults; use /dev/null to disable)")
}

// config builds the enumeration config for target from the flags.
func (f enumFlags) config(target string, sqliteRowLimit, readers int) (enum.Config, error) {
	limits := enum.DefaultExtractionLimits()
	limits.ExperimentalBinaryScan = *f.binary

	if *f.maxSize != "" {
		size, err := parseSize(*f.maxSize)
		if err != nil {
			return enum.Config{}, fmt.Errorf("parsing extract-max-size: %w", err)
		}
		limits.MaxSize = size
	}

	if *f.maxTotal != "" {
		size, err := parseSize(*f.maxTotal)
		if err != nil {
			return enum.Config{}, fmt.Errorf("parsing extract-max-total: %w", err)
		}
		limits.MaxTotal = size
	}

	limits.MaxDepth = *f.maxDepth
	limits.SQLiteRowLimit = sqliteRowLimit

	return enum.Config{
		Root:            target,
		MaxFileSize:     *f.maxFileSize,
		FollowSymlinks:  false,
		ExtractArchives: string(*f.extract),
		ExtractLimits:   limits,
		IgnoreFile:      *f.ignore,
		NumReaders:      readers,
	}, nil
}
