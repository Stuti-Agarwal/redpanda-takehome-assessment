// Client: POST /v1/querybatch for every package version, then GET /v1/vulns/{id} for each advisory named (https://google.github.io/osv.dev/api/).
// Only ecosystem, package name and version are sent, to one fixed host. Bounded batches, concurrency, response size and time; 429 and 5xx are retried.
// Any failure is an error for the whole check: a partial answer would read as "no vulnerabilities" for the packages it missed.

package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"cvetriage/internal/retry"
)

// Host is the only place the client sends anything.
const Host = "https://api.osv.dev"

// shortcut: batchSize, maxBody and concurrency are not measured against
// OSV; revisit if a scan is throttled or a response is cut.
const (
	batchSize   = 100     // queries per request
	maxBody     = 8 << 20 // bytes read from one response
	concurrency = 4       // advisory fetches in flight
	maxPages    = 20      // per query; OSV pages at about 1,000 advisories
)

// Defaults for the zero-value Client. shortcut: not measured against OSV,
// revisit if scans fail on OSV slowness rather than outages. With four
// tries the backoff caps are 1, 2 and 4 s, so retryMax never binds.
const (
	httpTimeout   = 30 * time.Second // one request
	retryAttempts = 4
	retryBase     = time.Second
	retryMax      = 10 * time.Second
)

// Package is one exact package version, in OSV's own terms.
type Package struct {
	Ecosystem string // "PyPI", "npm", "Go", "Maven", "Alpine:v3.14", ...
	Name      string
	Version   string
}

// Advisory is the part of an OSV record this build uses.
type Advisory struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Upstream []string `json:"upstream"` // distribution advisories name the CVE here
	// References of type PACKAGE are the package's home page, which for
	// GitHub advisories is its repository.
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []Range `json:"ranges"`
	} `json:"affected"`
}

// Range is one affected range as OSV writes it: a timeline of events.
type Range struct {
	Type   string `json:"type"`
	Events []struct {
		Introduced   string `json:"introduced,omitempty"`
		Fixed        string `json:"fixed,omitempty"`
		LastAffected string `json:"last_affected,omitempty"`
	} `json:"events"`
}

// Client talks to the OSV API. The zero value is ready to use.
type Client struct {
	HTTP  *http.Client // default: a client with a 30 s timeout
	Retry retry.Policy // default: 4 tries, 1 s to 10 s

	base string // tests point this at a stand-in server
}

// Check returns, for every package, the advisories OSV says affect that
// exact version. OSV decides; nothing here compares versions.
func (c Client) Check(ctx context.Context, pkgs []Package) (map[Package][]Advisory, error) {
	if c.HTTP == nil {
		c.HTTP = &http.Client{Timeout: httpTimeout}
	}
	if c.Retry.Attempts == 0 {
		c.Retry = retry.Policy{Attempts: retryAttempts, Base: retryBase, Max: retryMax}
	}
	if c.base == "" {
		c.base = Host
	}

	ids := map[Package][]string{}
	for start := 0; start < len(pkgs); start += batchSize {
		batch := pkgs[start:min(start+batchSize, len(pkgs))]
		tokens := make([]string, len(batch))
		pending := make([]int, len(batch))
		for i := range pending {
			pending[i] = i
		}
		for page := 0; len(pending) > 0; page++ {
			if page == maxPages {
				return nil, fmt.Errorf("osv: more than %d pages for one package; stopped", maxPages)
			}
			type query struct {
				Package struct {
					Ecosystem string `json:"ecosystem"`
					Name      string `json:"name"`
				} `json:"package"`
				Version   string `json:"version"`
				PageToken string `json:"page_token,omitempty"`
			}
			req := struct {
				Queries []query `json:"queries"`
			}{}
			for _, i := range pending {
				q := query{Version: batch[i].Version, PageToken: tokens[i]}
				q.Package.Ecosystem, q.Package.Name = batch[i].Ecosystem, batch[i].Name
				req.Queries = append(req.Queries, q)
			}
			var resp struct {
				Results []struct {
					Vulns []struct {
						ID string `json:"id"`
					} `json:"vulns"`
					NextPageToken string `json:"next_page_token"`
				} `json:"results"`
			}
			if err := c.call(ctx, http.MethodPost, "/v1/querybatch", req, &resp); err != nil {
				return nil, err
			}
			if len(resp.Results) != len(pending) {
				return nil, fmt.Errorf("osv: %d results for %d queries", len(resp.Results), len(pending))
			}
			var next []int
			for n, r := range resp.Results {
				i := pending[n]
				for _, v := range r.Vulns {
					ids[batch[i]] = append(ids[batch[i]], v.ID)
				}
				if r.NextPageToken != "" {
					tokens[i] = r.NextPageToken
					next = append(next, i)
				}
			}
			pending = next
		}
	}

	// Each advisory is fetched once, however many packages it affects.
	unique := map[string]*Advisory{}
	for _, list := range ids {
		for _, id := range list {
			unique[id] = nil
		}
	}
	order := make([]string, 0, len(unique))
	for id := range unique {
		order = append(order, id)
	}
	sort.Strings(order)
	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		first error
		slots = make(chan struct{}, concurrency)
	)
	for _, id := range order {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			var adv Advisory
			err := c.call(ctx, http.MethodGet, "/v1/vulns/"+url.PathEscape(id), nil, &adv)
			mu.Lock()
			defer mu.Unlock()
			if err != nil && first == nil {
				first = err
			}
			unique[id] = &adv
		}()
	}
	wg.Wait()
	if first != nil {
		return nil, first
	}
	out := map[Package][]Advisory{}
	for p, list := range ids {
		for _, id := range list {
			out[p] = append(out[p], *unique[id])
		}
	}
	return out, nil
}

// call makes one request with retries. A 4xx other than 429 is final.
func (c Client) call(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	return retry.Do(ctx, c.Retry, func(ctx context.Context) error {
		req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
		if err != nil {
			return retry.Permanent(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "cve-triage/0.1")
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return fmt.Errorf("osv: %s %s: %w", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }() // read only: a close error loses nothing
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
		switch {
		case err != nil:
			return fmt.Errorf("osv: %s %s: %w", method, path, err)
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			return fmt.Errorf("osv: %s %s: status %d", method, path, resp.StatusCode)
		case resp.StatusCode != http.StatusOK:
			return retry.Permanent(fmt.Errorf("osv: %s %s: status %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(b[:min(len(b), 200)]))))
		case len(b) > maxBody:
			return retry.Permanent(fmt.Errorf("osv: %s %s: response over %d bytes", method, path, maxBody))
		}
		if err := json.Unmarshal(b, out); err != nil {
			return retry.Permanent(fmt.Errorf("osv: %s %s: %w", method, path, err))
		}
		return nil
	})
}
