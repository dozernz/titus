package serve

import (
	"encoding/json"

	"github.com/praetorian-inc/titus/pkg/scanner"
	"github.com/praetorian-inc/titus/pkg/types"
)

// Request represents an incoming NDJSON request
type Request struct {
	Type string `json:"type"` // "scan" | "scan_batch" | "validate" | "scan_path" | "scan_git" | "close"
	// ID is chosen by the caller. A request with an id (protocol v2) runs
	// concurrently with other such requests and its response echoes the id;
	// a request without one (v1) is handled before the next is read.
	ID      string          `json:"id,omitempty"`
	Payload json.RawMessage `json:"payload"`
	// Provenance is an optional free-form JSON object describing where the
	// scanned content came from (for example {"source":"...","path":"...",
	// "url":"..."}). It may also be given inside the payload, which takes
	// precedence. With a datastore (--datastore) it is stored as extended
	// provenance on every blob the request scanned.
	Provenance map[string]any `json:"provenance,omitempty"`
}

// ScanPayload is the payload for "scan" requests
type ScanPayload struct {
	Content    string         `json:"content"`
	Source     string         `json:"source"`
	Provenance map[string]any `json:"provenance,omitempty"`
}

// ScanBatchPayload is the payload for "scan_batch" requests
type ScanBatchPayload struct {
	Items      []scanner.ContentItem `json:"items"`
	Provenance map[string]any        `json:"provenance,omitempty"`
}

// Response represents an outgoing NDJSON response
type Response struct {
	Success bool            `json:"success"`
	Type    string          `json:"type"`         // "ready" | "scan" | "scan_batch" | "validate" | "error"
	ID      string          `json:"id,omitempty"` // the request's id (v2 requests only)
	Data    json.RawMessage `json:"data,omitempty"`
	Error   string          `json:"error,omitempty"`
}

// ReadyData is the data field for "ready" responses
type ReadyData struct {
	Version string `json:"version"`
}

// ValidatePayload is the payload for "validate" requests
type ValidatePayload struct {
	RuleID      string            `json:"rule_id"`
	Secret      string            `json:"secret"`
	NamedGroups map[string]string `json:"named_groups"`
}

// ValidateResult is the result for "validate" responses
type ValidateResult struct {
	Status     string            `json:"status"`
	Confidence float64           `json:"confidence"`
	Message    string            `json:"message"`
	Details    map[string]string `json:"details,omitempty"`
}

// ScanPathPayload is the payload for "scan_path" requests. Path, Source and
// Git are the v2 fields (a request with an id), which uses the server's
// extraction, ignore and size options. MaxFileSize, ExtractArchives and
// IgnoreFile apply to v1 requests only.
type ScanPathPayload struct {
	Path            string `json:"path"`
	Source          string `json:"source,omitempty"`
	Git             bool   `json:"git,omitempty"`
	MaxFileSize     int64  `json:"max_file_size,omitempty"`
	ExtractArchives string `json:"extract_archives,omitempty"`
	IgnoreFile      string `json:"ignore_file,omitempty"`
	// Provenance is stored on every blob scanned (see Request.Provenance), in
	// addition to the file, archive member or git provenance of the blob.
	Provenance map[string]any `json:"provenance,omitempty"`
}

// ScanPathData is the data of a v2 "scan_path" response.
type ScanPathData struct {
	Source string `json:"source"`
	// FilesScanned counts the blobs enumerated: files, archive members and,
	// with git, blobs from history (each location counts).
	FilesScanned int64 `json:"files_scanned"`
	// BytesScanned is the total size of those blobs.
	BytesScanned int64 `json:"bytes_scanned"`
	// BlobsDeduped counts blobs not matched again because the same content
	// was already matched by this server process (in this request or an
	// earlier one); their matches are reported from the cache.
	BlobsDeduped int64       `json:"blobs_deduped"`
	Matches      []PathMatch `json:"matches"`
}

// PathMatch is a v1 match object plus every location of its blob in the
// scanned target.
type PathMatch struct {
	*types.Match
	Locations []PathLocation `json:"locations"`
}

// PathLocation is one place a matching blob was found. Path is relative to
// the scanned directory (the file's name when a file was scanned), with "!"
// between archive levels: "pkg.zip!inner/a.tar.gz!etc/app.env". Commit and
// CommitDate (RFC 3339) are set for blobs found in git history, and null for
// files and working-tree copies.
type PathLocation struct {
	Path       string  `json:"path"`
	Commit     *string `json:"commit"`
	CommitDate *string `json:"commit_date"`
}

// ScanGitPayload is the payload for "scan_git" requests
type ScanGitPayload struct {
	Path        string         `json:"path"`
	WalkAll     bool           `json:"walk_all,omitempty"`
	MaxFileSize int64          `json:"max_file_size,omitempty"`
	Provenance  map[string]any `json:"provenance,omitempty"`
}

// ScanBlobResult is a streaming result for a single blob with matches
type ScanBlobResult struct {
	Source  string         `json:"source"`
	Kind    string         `json:"kind"`
	Matches []*types.Match `json:"matches"`
}

// ScanDoneData is the final message after a scan_path or scan_git completes
type ScanDoneData struct {
	TotalMatches int `json:"total_matches"`
	TotalBlobs   int `json:"total_blobs"`
	// BlobsDeduped counts blobs not matched again because the same content
	// was already matched by this server process.
	BlobsDeduped int64 `json:"blobs_deduped"`
}
