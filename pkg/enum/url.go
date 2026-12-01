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
	"time"

	"github.com/praetorian-inc/titus/pkg/types"
)

// URLEnumerator downloads and scans one URL at a time. A temporary file is
// removed before the next download begins, including when scanning fails.
type URLEnumerator struct {
	URLs   []string
	Config Config
	Client *http.Client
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
	for _, raw := range e.URLs {
		if err := e.scanOne(ctx, client, raw, callback); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (e *URLEnumerator) scanOne(ctx context.Context, client *http.Client, raw string, callback func([]byte, types.BlobID, types.Provenance) error) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid HTTP(S) URL: %q", raw)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("downloading %s: %w", raw, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("downloading %s: HTTP %d", raw, resp.StatusCode)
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
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	limit := e.Config.MaxFileSize
	var source io.Reader = resp.Body
	if limit > 0 {
		source = io.LimitReader(resp.Body, limit+1)
	}
	n, err := io.Copy(f, source)
	if err != nil {
		return fmt.Errorf("downloading %s: %w", raw, err)
	}
	if limit > 0 && n > limit {
		return fmt.Errorf("download %s exceeds --max-file-size (%d bytes)", raw, limit)
	}
	if err := f.Close(); err != nil {
		return err
	}
	config := e.Config
	config.Root = f.Name()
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
