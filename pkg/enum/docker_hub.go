package enum

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"

	"github.com/praetorian-inc/titus/pkg/netpolicy"
)

func isDockerHub(host string) bool {
	switch strings.ToLower(host) {
	case "docker.io", name.DefaultRegistry, "registry-1.docker.io", "hub.docker.com":
		return true
	default:
		return false
	}
}

func dockerHubEntries(ctx context.Context, namespace, repository string) ([]DockerTag, error) {
	if err := netpolicy.Require("Docker Hub listing"); err != nil {
		return nil, err
	}
	endpoint := &url.URL{
		Scheme:   "https",
		Host:     "hub.docker.com",
		Path:     "/v2/namespaces/" + namespace + "/repositories",
		RawQuery: "page_size=100",
	}
	if repository != "" {
		endpoint.Path += "/" + repository + "/tags"
	}
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 || req.URL.Scheme != endpoint.Scheme || req.URL.Host != endpoint.Host {
				return fmt.Errorf("unexpected Docker Hub redirect")
			}
			return nil
		},
	}
	entries, err := fetchDockerHubEntries(ctx, client, endpoint)
	if err != nil {
		return nil, fmt.Errorf("listing Docker Hub %s: %w", endpoint.Path, err)
	}
	return entries, nil
}

func fetchDockerHubEntries(ctx context.Context, client *http.Client, endpoint *url.URL) ([]DockerTag, error) {
	var entries []DockerTag
	seen := make(map[string]bool)
	for page := endpoint; page != nil; {
		if page.Scheme != endpoint.Scheme || page.Host != endpoint.Host || page.User != nil {
			return nil, fmt.Errorf("unexpected Docker Hub pagination URL")
		}
		if seen[page.String()] {
			return nil, fmt.Errorf("repeated Docker Hub pagination URL")
		}
		seen[page.String()] = true
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, page.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", userAgent())
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("HTTP %s", resp.Status)
		}
		var result struct {
			Results []DockerTag
			Next    string
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&result)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		entries = append(entries, result.Results...)
		if result.Next == "" {
			break
		}
		page, err = page.Parse(result.Next)
		if err != nil {
			return nil, err
		}
	}
	return entries, nil
}
