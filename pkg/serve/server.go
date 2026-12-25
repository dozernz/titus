package serve

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"runtime"
	"sync"

	"github.com/praetorian-inc/titus/pkg/enum"
	"github.com/praetorian-inc/titus/pkg/netpolicy"
	"github.com/praetorian-inc/titus/pkg/scanner"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/praetorian-inc/titus/pkg/validator"
)

// Version is the server protocol version. 2.x adds request ids, concurrent
// processing of requests that carry one, and the v2 scan_path response.
const Version = "2.0.0"

// Server manages the streaming scanner
type Server struct {
	core      *scanner.Core
	validator *validator.Engine
	encoder   *json.Encoder
	decoder   *json.Decoder
	encoderMu sync.Mutex

	// workers bounds the requests with an id that run at once, and is the
	// size of the matching pool all requests share.
	workers int
	pool    chan func() // the shared matching pool, while Run runs
	cache   *blobCache  // matches of every blob matched by this server
	// pathConfig holds the extraction, ignore and size options of v2
	// scan_path requests; Root is set per request.
	pathConfig enum.Config
	// rec, when set, records every blob scanned (see Recorder).
	rec *Recorder
}

// Options configures a Server. The zero value means NumCPU workers and the
// default file size and extraction limits, with archive extraction off.
type Options struct {
	// Workers bounds concurrent requests (those with an id) and concurrent
	// blob matching. Below 1 means runtime.NumCPU().
	Workers int
	// PathConfig is the enumeration config of v2 scan_path requests (the
	// options of "titus scan": extraction, binary scan, ignore file, size
	// limits). Its Root is ignored.
	PathConfig enum.Config
	// Recorder, when not nil, receives every blob scanned by every request
	// type, with its matches and provenance. The server flushes it before it
	// answers a request.
	Recorder *Recorder
}

// NewServer creates a new streaming server
func NewServer(core *scanner.Core, in io.Reader, out io.Writer) *Server {
	s := &Server{
		core:    core,
		encoder: json.NewEncoder(out),
		decoder: json.NewDecoder(bufio.NewReader(in)),
		cache:   newBlobCache(),
	}
	s.SetOptions(Options{})
	return s
}

// SetOptions applies o. Call it before Run.
func (s *Server) SetOptions(o Options) {
	s.workers = o.Workers
	if s.workers < 1 {
		s.workers = max(runtime.NumCPU(), 1)
	}
	s.rec = o.Recorder
	s.pathConfig = o.PathConfig
	if s.pathConfig.ExtractLimits == (enum.ExtractionLimits{}) {
		s.pathConfig.ExtractLimits = enum.DefaultExtractionLimits()
	}
	if s.pathConfig.NumReaders < 1 {
		s.pathConfig.NumReaders = s.workers
	}
}

// SetValidator sets the validator engine
func (s *Server) SetValidator(v *validator.Engine) {
	s.validator = v
}

// Run starts the server main loop. A request without an id (protocol v1) is
// handled before the next request is read; a request with an id runs
// concurrently with others, up to the configured workers, and its response
// echoes the id. "close", the end of input and a decode error all wait for
// the requests in flight before Run returns.
func (s *Server) Run(ctx context.Context) error {
	// Send ready signal
	s.sendReady()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopPool := s.startPool()
	defer stopPool()
	if s.rec != nil {
		defer s.rec.Flush()
	}

	var inflight sync.WaitGroup
	slots := make(chan struct{}, s.workers)

	// dispatch handles req and reports whether the server should exit.
	dispatch := func(req Request) bool {
		if req.Type == "close" {
			return true
		}
		if req.ID == "" {
			return s.processRequest(ctx, req)
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return false
		}
		inflight.Add(1)
		go func() {
			defer inflight.Done()
			defer func() { <-slots }()
			s.processRequestV2(ctx, req)
		}()
		return false
	}

	// Use buffered channels for incoming requests
	reqChan := make(chan Request, 1)
	errChan := make(chan error, 1)

	go func() {
		for {
			var req Request
			if err := s.decoder.Decode(&req); err != nil {
				errChan <- err
				return
			}
			select {
			case reqChan <- req:
			case <-ctx.Done():
				return
			}
		}
	}()

	// Process requests until stdin closes, "close" arrives or ctx cancels.
	for {
		select {
		case <-ctx.Done():
			inflight.Wait()
			return ctx.Err()
		case err := <-errChan:
			// Drain any pending requests before handling EOF
			for {
				select {
				case req := <-reqChan:
					if dispatch(req) {
						inflight.Wait()
						return nil
					}
				default:
					// No more pending requests
					inflight.Wait()
					if err == io.EOF {
						return nil
					}
					s.sendError("decode", err.Error())
					return nil
				}
			}
		case req := <-reqChan:
			if dispatch(req) {
				inflight.Wait()
				return nil
			}
		}
	}
}

// processRequest handles a single v1 request (no id) and returns true if the
// server should exit
func (s *Server) processRequest(ctx context.Context, req Request) bool {
	payload := requestPayload(req)
	switch req.Type {
	case "scan":
		s.handleScan(ctx, payload)
	case "scan_batch":
		s.handleScanBatch(ctx, payload)
	case "validate":
		s.handleValidate(ctx, payload)
	case "scan_path":
		s.handleScanPath(ctx, payload)
	case "scan_git":
		s.handleScanGit(ctx, payload, "")
	case "close":
		return true
	default:
		s.sendError("unknown", "unknown request type: "+req.Type)
	}
	return false
}

// processRequestV2 handles a request with an id. Exactly one response is
// sent, with the request's type and id.
func (s *Server) processRequestV2(ctx context.Context, req Request) {
	var (
		data any
		err  error
	)
	payload := requestPayload(req)
	switch req.Type {
	case "scan":
		data, err = s.scan(ctx, payload)
	case "scan_batch":
		data, err = s.scanBatch(ctx, payload)
	case "validate":
		data, err = s.validate(ctx, payload)
	case "scan_path":
		data, err = s.scanPathV2(ctx, payload)
	case "scan_git":
		// Streams scan_git_result messages and scan_git_done, each with id.
		s.handleScanGit(ctx, payload, req.ID)
		return
	default:
		err = errors.New("unknown request type: " + req.Type)
	}
	if beforeRespondV2 != nil {
		beforeRespondV2(req)
	}
	s.respond(req.Type, req.ID, data, err)
}

// beforeRespondV2, when set by a test, runs before each v2 response is sent.
var beforeRespondV2 func(Request)

// respond sends a success response carrying data, or an error response.
func (s *Server) respond(reqType, id string, data any, err error) {
	if err != nil {
		s.send(Response{Success: false, Type: reqType, ID: id, Error: err.Error()})
		return
	}
	raw, err := json.Marshal(data)
	if err != nil {
		s.send(Response{Success: false, Type: reqType, ID: id, Error: err.Error()})
		return
	}
	s.send(Response{Success: true, Type: reqType, ID: id, Data: raw})
}

// send writes one response line. Responses from concurrent requests never
// interleave.
func (s *Server) send(r Response) error {
	s.encoderMu.Lock()
	defer s.encoderMu.Unlock()
	return s.encoder.Encode(r)
}

func (s *Server) sendReady() {
	data, _ := json.Marshal(ReadyData{Version: Version})
	_ = s.send(Response{
		Success: true,
		Type:    "ready",
		Data:    data,
	})
}

func (s *Server) handleScan(ctx context.Context, payload json.RawMessage) {
	result, err := s.scan(ctx, payload)
	s.respond("scan", "", result, err)
}

func (s *Server) scan(ctx context.Context, payload json.RawMessage) (*scanner.ScanResult, error) {
	var p ScanPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil, err
	}

	var (
		result  *scanner.ScanResult
		scanErr error
	)
	if err := s.do(ctx, func() { result, scanErr = s.core.Scan(p.Content, p.Source) }); err != nil {
		return nil, err
	}
	if err := scanErr; err != nil {
		return nil, err
	}

	populateSourcePositions([]byte(p.Content), result.Matches)
	s.recordContent(p.Content, p.Source, p.Provenance, result.Matches)
	s.flushRecorder()
	return result, nil
}

func (s *Server) handleScanBatch(ctx context.Context, payload json.RawMessage) {
	result, err := s.scanBatch(ctx, payload)
	s.respond("scan_batch", "", result, err)
}

func (s *Server) scanBatch(ctx context.Context, payload json.RawMessage) (*scanner.BatchScanResult, error) {
	var p ScanBatchPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil, err
	}

	var (
		result  *scanner.BatchScanResult
		scanErr error
	)
	if err := s.do(ctx, func() { result, scanErr = s.core.ScanBatch(p.Items) }); err != nil {
		return nil, err
	}
	if err := scanErr; err != nil {
		return nil, err
	}

	for i, scanResult := range result.Results {
		populateSourcePositions([]byte(p.Items[i].Content), scanResult.Matches)
		s.recordContent(p.Items[i].Content, p.Items[i].Source, p.Provenance, scanResult.Matches)
	}
	s.flushRecorder()
	return result, nil
}

func (s *Server) handleValidate(ctx context.Context, payload json.RawMessage) {
	result, err := s.validate(ctx, payload)
	s.respond("validate", "", result, err)
}

func (s *Server) validate(ctx context.Context, payload json.RawMessage) (*ValidateResult, error) {
	var p ValidatePayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil, err
	}

	// Validation calls the secret's source API: offline unless opted in.
	if err := netpolicy.Require("validate requests"); err != nil {
		return nil, err
	}

	// Check if validator is available
	if s.validator == nil {
		return nil, errors.New("validator not configured")
	}

	// Create a types.Match from the payload
	match := &types.Match{
		RuleID:      p.RuleID,
		NamedGroups: make(map[string][]byte),
	}

	// Convert string named groups to byte slices
	for key, value := range p.NamedGroups {
		match.NamedGroups[key] = []byte(value)
	}

	// Add the secret to named groups if not already present
	if _, exists := match.NamedGroups["secret"]; !exists {
		match.NamedGroups["secret"] = []byte(p.Secret)
	}

	// Validate the match
	validationResult, err := s.validator.ValidateMatch(ctx, match)
	if err != nil {
		return nil, err
	}

	// Convert ValidationResult to ValidateResult
	return &ValidateResult{
		Status:     string(validationResult.Status),
		Confidence: validationResult.Confidence,
		Message:    validationResult.Message,
		Details:    validationResult.Details,
	}, nil
}

// handleScanPath is the v1 scan_path request: results stream as
// scan_path_result messages, then scan_path_done. It uses the server's
// scan_path options; the payload's max_file_size, extract_archives and
// ignore_file override them.
func (s *Server) handleScanPath(ctx context.Context, payload json.RawMessage) {
	var p ScanPathPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		s.sendError("scan_path", err.Error())
		return
	}

	enumerator := enum.NewFilesystemEnumerator(s.requestConfig(p.Path, p))
	s.streamEnumeration(ctx, enumerator, "scan_path", "", p.Provenance)
}

// handleScanGit streams the results of a git history scan (scan_git_result
// messages, then scan_git_done). id is echoed on every message.
func (s *Server) handleScanGit(ctx context.Context, payload json.RawMessage, id string) {
	var p ScanGitPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		s.respond("scan_git", id, nil, err)
		return
	}

	maxFileSize := s.pathConfig.MaxFileSize
	if p.MaxFileSize > 0 {
		maxFileSize = p.MaxFileSize
	}

	enumerator := enum.NewGitEnumerator(enum.Config{
		Root:        p.Path,
		MaxFileSize: maxFileSize,
	})
	enumerator.WalkAll = p.WalkAll

	s.streamEnumeration(ctx, enumerator, "scan_git", id, p.Provenance)
}

// streamEnumeration matches every blob on the shared pool and sends a
// <prefix>_result message per blob location with matches, then
// <prefix>_done with the counts.
func (s *Server) streamEnumeration(ctx context.Context, enumerator enum.Enumerator, prefix, id string, provenance map[string]any) {
	stats, err := s.enumerateAndMatch(ctx, enumerator, provenance, func(prov types.Provenance, matches []*types.Match) error {
		data, err := json.Marshal(ScanBlobResult{
			Source:  prov.Path(),
			Kind:    prov.Kind(),
			Matches: matches,
		})
		if err != nil {
			return err
		}
		return s.send(Response{
			Success: true,
			Type:    prefix + "_result",
			ID:      id,
			Data:    data,
		})
	})
	if err != nil {
		s.respond(prefix, id, nil, err)
		return
	}

	s.respond(prefix+"_done", id, ScanDoneData{
		TotalMatches: int(stats.matches.Load()),
		TotalBlobs:   int(stats.blobs.Load()),
		BlobsDeduped: stats.deduped.Load(),
	}, nil)
}

// requestPayload returns the request's payload, with the request's own
// "provenance" object added to it unless the payload has one.
func requestPayload(req Request) json.RawMessage {
	if len(req.Provenance) == 0 {
		return req.Payload
	}
	fields := map[string]json.RawMessage{}
	if len(req.Payload) > 0 {
		if err := json.Unmarshal(req.Payload, &fields); err != nil {
			return req.Payload // not an object: the handler reports it
		}
	}
	if _, ok := fields["provenance"]; ok {
		return req.Payload
	}
	raw, err := json.Marshal(req.Provenance)
	if err != nil {
		return req.Payload
	}
	fields["provenance"] = raw
	out, err := json.Marshal(fields)
	if err != nil {
		return req.Payload
	}
	return out
}

// recordContent records a blob scanned by a scan or scan_batch request. Its
// provenance is the request's provenance object, with the item's source as
// its "path" when it has none, or just the item's source.
func (s *Server) recordContent(content, source string, provenance map[string]any, matches []*types.Match) {
	if s.rec == nil {
		return
	}
	payload := map[string]any{}
	if provenance != nil {
		maps.Copy(payload, provenance)
	} else {
		payload["source"] = "serve"
	}
	if _, ok := payload["path"]; !ok && source != "" {
		payload["path"] = source
	}
	data := []byte(content)
	blobID := types.ComputeBlobID(data)
	s.rec.StoreBlob(data, len(matches) > 0)
	s.rec.Record(blobID, int64(len(data)), []types.Provenance{types.ExtendedProvenance{Payload: payload}}, matches)
}

func (s *Server) flushRecorder() {
	if s.rec != nil {
		s.rec.Flush()
	}
}

func populateSourcePositions(content []byte, matches []*types.Match) {
	for _, m := range matches {
		startLine, startCol := types.ComputeLineColumn(content, int(m.Location.Offset.Start))
		endLine, endCol := types.ComputeLineColumn(content, int(m.Location.Offset.End))
		m.Location.Source.Start.Line = startLine
		m.Location.Source.Start.Column = startCol
		m.Location.Source.End.Line = endLine
		m.Location.Source.End.Column = endCol
	}
}

func (s *Server) sendError(reqType, msg string) {
	_ = s.send(Response{
		Success: false,
		Type:    reqType,
		Error:   msg,
	})
}
