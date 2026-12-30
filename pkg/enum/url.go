package enum

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/praetorian-inc/titus/pkg/types"
)

// URLEnumerator downloads URLs and scans them. Up to Workers downloads run at
// once (1 when Workers is below 1), each into its own temporary file, but the
// downloads are scanned one at a time in the order of URLs, so the blobs and
// the first error reported are the same as with sequential downloads. At most
// Workers temporary files exist at a time; each is removed once scanned,
// including when scanning fails.
type URLEnumerator struct {
	URLs    []string
	Config  Config
	Client  *http.Client
	Workers int
}

// urlDownload is a finished download, waiting to be scanned.
type urlDownload struct {
	path string // temporary file; "" when err is set
	err  error
}

func (e *URLEnumerator) Enumerate(ctx context.Context, callback func([]byte, types.BlobID, types.Provenance) error) error {
	client := e.Client
	if client == nil {
		client = &http.Client{
			Timeout: 5 * time.Minute,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 10 || (req.URL.Scheme != "http" && req.URL.Scheme != "https") {
					return fmt.Errorf("unsupported URL redirect")
				}
				return nil
			},
		}
	}
	workers := max(e.Workers, 1)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// slots bounds the downloads that are running or waiting to be scanned.
	// The dispatcher takes a slot before it starts the next download, in URL
	// order; the scanner frees it once that download's file is removed.
	slots := make(chan struct{}, workers)
	results := make([]chan urlDownload, len(e.URLs))
	for i := range results {
		results[i] = make(chan urlDownload, 1)
	}
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
		// Remove downloads that finished after the scan stopped.
		for _, ch := range results {
			select {
			case d := <-ch:
				if d.path != "" {
					_ = os.Remove(d.path)
				}
			default:
			}
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i, raw := range e.URLs {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				path, err := e.download(ctx, client, raw)
				results[i] <- urlDownload{path: path, err: err}
			}()
		}
	}()

	for i, raw := range e.URLs {
		var d urlDownload
		select {
		case d = <-results[i]:
		case <-ctx.Done():
			return ctx.Err()
		}
		err := d.err
		if err == nil {
			err = e.scanFile(ctx, d.path, raw, callback)
			_ = os.Remove(d.path)
		}
		<-slots
		if err != nil {
			return err
		}
	}
	return ctx.Err()
}

// download fetches raw into a temporary file and returns its path. The file
// keeps the URL's extension so archive extraction uses the same file type
// rules as a local scan.
func (e *URLEnumerator) download(ctx context.Context, client *http.Client, raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid HTTP(S) URL: %q", raw)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("downloading %s: %w", raw, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("downloading %s: HTTP %d", raw, resp.StatusCode)
	}

	// Preserve the URL's extension so archive extraction uses the same file
	// type rules as a local scan. Query strings never become part of the name.
	ext := filepath.Ext(u.Path)
	if strings.HasSuffix(strings.ToLower(u.Path), ".tar.gz") {
		ext = ".tar.gz"
	}
	if len(ext) > 16 || strings.ContainsAny(ext, `/\\:*?"<>|`) {
		ext = ""
	}
	f, err := os.CreateTemp("", "titus-url-*"+ext)
	if err != nil {
		return "", err
	}
	keep := false
	defer func() {
		_ = f.Close()
		if !keep {
			_ = os.Remove(f.Name())
		}
	}()
	limit := e.Config.MaxFileSize
	var source io.Reader = resp.Body
	if limit > 0 {
		source = io.LimitReader(resp.Body, limit+1)
	}
	n, err := io.Copy(f, source)
	if err != nil {
		return "", fmt.Errorf("downloading %s: %w", raw, err)
	}
	if limit > 0 && n > limit {
		e.Config.countOversized()
		return "", fmt.Errorf("download %s exceeds --max-file-size (%d bytes)", raw, limit)
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	keep = true
	return f.Name(), nil
}

// scanFile scans a downloaded file, reporting the URL as its path.
func (e *URLEnumerator) scanFile(ctx context.Context, path, raw string, callback func([]byte, types.BlobID, types.Provenance) error) error {
	config := e.Config
	config.Root = path
	return NewFilesystemEnumerator(config).Enumerate(ctx, func(content []byte, id types.BlobID, prov types.Provenance) error {
		switch p := prov.(type) {
		case types.FileProvenance:
			p.FilePath = raw
			prov = p
		case types.ArchiveProvenance:
			p.ArchivePath = raw
			prov = p
		}
		return callback(content, id, prov)
	})
}
