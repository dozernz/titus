package serve

import (
	"context"
	"fmt"
	"sync"

	"github.com/praetorian-inc/titus/pkg/datastore"
	"github.com/praetorian-inc/titus/pkg/store"
	"github.com/praetorian-inc/titus/pkg/types"
)

// recordBatchSize is how many blobs a Recorder collects before it writes
// them in one transaction.
const recordBatchSize = 64

// Scorer scores a new finding. *scoring.Engine implements it.
type Scorer interface {
	Score(ctx context.Context, f *types.Finding, matches []*types.Match, rule *types.Rule) *types.Score
}

// Recorder writes every blob a Server scans to a store, with its matches,
// findings and provenance, as "titus scan --output" does, so "titus explore"
// and "titus report" can read the result. It is safe for concurrent use:
// blobs are collected and written in batches under one lock.
type Recorder struct {
	store  store.Store
	blobs  *datastore.BlobStore // nil: blob contents are not kept
	rules  map[string]*types.Rule
	scorer Scorer
	logf   func(format string, args ...any)

	// allBlobs records blobs without matches too (see SetAllBlobs).
	allBlobs bool

	mu      sync.Mutex
	pending []recordItem
}

// SetAllBlobs makes the Recorder keep blobs without matches, with their
// provenance (and content, with a blob store), like "titus scan" does. By
// default only blobs with matches are kept: explore and report only show
// those, and recording every clean blob makes the datastore grow with
// everything scanned.
func (r *Recorder) SetAllBlobs(all bool) { r.allBlobs = all }

type recordItem struct {
	blobID  types.BlobID
	size    int64
	provs   []types.Provenance
	matches []*types.Match
}

// NewRecorder stores rules (matches and findings refer to them) and returns a
// Recorder that writes to s. blobs, when not nil, receives the content of
// every blob (see StoreBlob). scorer may be nil: findings then have no
// score. logf reports write errors, which never fail a request.
func NewRecorder(s store.Store, blobs *datastore.BlobStore, rules []*types.Rule, scorer Scorer, logf func(string, ...any)) (*Recorder, error) {
	r := &Recorder{
		store:  s,
		blobs:  blobs,
		rules:  make(map[string]*types.Rule, len(rules)),
		scorer: scorer,
		logf:   logf,
	}
	for _, rule := range rules {
		if err := s.AddRule(rule); err != nil {
			return nil, fmt.Errorf("storing rule: %w", err)
		}
		r.rules[rule.ID] = rule
	}
	return r, nil
}

// Record queues a scanned blob with every provenance it was found under.
// A blob without matches is skipped unless SetAllBlobs(true). It writes the
// batch once it is full; write errors are logged.
func (r *Recorder) Record(blobID types.BlobID, size int64, provs []types.Provenance, matches []*types.Match) {
	if len(matches) == 0 && !r.allBlobs {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pending = append(r.pending, recordItem{blobID: blobID, size: size, provs: provs, matches: matches})
	if len(r.pending) >= recordBatchSize {
		r.flushLocked()
	}
}

// StoreBlob keeps the content of a blob, when the Recorder was given a blob
// store.
// store, and the blob has matches or SetAllBlobs(true).
func (r *Recorder) StoreBlob(content []byte, hasMatches bool) {
	if r.blobs == nil || (!hasMatches && !r.allBlobs) {
		return
	}
	if _, err := r.blobs.Store(content); err != nil {
		r.logf("warning: storing blob: %v\n", err)
	}
}

// Flush writes every queued blob.
func (r *Recorder) Flush() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.flushLocked()
}

func (r *Recorder) flushLocked() {
	if len(r.pending) == 0 {
		return
	}
	batch := r.pending
	r.pending = nil
	// Scoring here never leaves the process (no scope checks), so it does
	// not depend on the request's context.
	ctx := context.Background()
	err := r.store.ExecBatch(func(tx store.Store) error {
		for _, item := range batch {
			if err := r.writeItem(ctx, tx, item); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		return
	}
	// One bad blob must not lose its batch: write the blobs one by one.
	for _, item := range batch {
		if err := r.store.ExecBatch(func(tx store.Store) error { return r.writeItem(ctx, tx, item) }); err != nil {
			r.logf("warning: writing datastore (blob %s): %v\n", item.blobID.Hex(), err)
		}
	}
}

func (r *Recorder) writeItem(ctx context.Context, tx store.Store, item recordItem) error {
	if err := tx.AddBlob(item.blobID, item.size); err != nil {
		return fmt.Errorf("storing blob: %w", err)
	}
	for _, prov := range item.provs {
		if err := tx.AddProvenance(item.blobID, prov); err != nil {
			return fmt.Errorf("storing provenance: %w", err)
		}
		// Locations are stored for blobs with matches only, as in scan.
		if len(item.matches) > 0 {
			if err := tx.AddOccurrences(item.blobID, types.OccurrencesOf(prov)); err != nil {
				return fmt.Errorf("storing locations: %w", err)
			}
		}
	}
	for _, match := range item.matches {
		if err := tx.AddMatch(match); err != nil {
			return fmt.Errorf("storing match: %w", err)
		}
		rule, ok := r.rules[match.RuleID]
		if !ok {
			return fmt.Errorf("rule not found: %s", match.RuleID)
		}
		findingID := types.ComputeFindingID(rule.StructuralID, match.Groups)
		exists, err := tx.FindingExists(findingID)
		if err != nil {
			return fmt.Errorf("checking finding: %w", err)
		}
		if exists {
			continue
		}
		f := &types.Finding{ID: findingID, RuleID: match.RuleID, Groups: match.Groups}
		if r.scorer != nil {
			f.Score = r.scorer.Score(ctx, f, []*types.Match{match}, rule)
		}
		if err := tx.AddFinding(f); err != nil {
			return fmt.Errorf("storing finding: %w", err)
		}
	}
	return nil
}
