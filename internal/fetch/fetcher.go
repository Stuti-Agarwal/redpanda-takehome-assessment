// Fetcher and New: an http.Client whose dialer refuses non-public addresses, with a total timeout and no cookie jar or proxy.
// Fetch: validate URL, check the cache, GET with a size cap and content-type allowlist, convert to text, sanitise, hash.
// Advisories: select the best references of a CVE and fetch them; a failed fetch is logged and skipped, never fatal.

package fetch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	"cvetriage/internal/config"
	"cvetriage/internal/cve"
)

// Fetcher downloads advisory pages.
type Fetcher struct {
	cfg   config.Fetch
	http  *http.Client
	cache *ttlCache
	log   *slog.Logger
	// OnFailure, when set, is called once per failed fetch (for a metric). A
	// 404 is not a failure: the page does not exist, and the release-tag
	// lookup expects one of its two guesses to 404 every time.
	OnFailure func()
}

// New returns a Fetcher.
func New(cfg config.Fetch, log *slog.Logger) *Fetcher {
	const (
		// cfg.Timeout bounds the whole request; these only fail a dead host
		// sooner. shortcut: not measured, revisit if slow but working
		// advisory hosts start failing at connect or handshake.
		dialTimeout = 5 * time.Second
		tlsTimeout  = 5 * time.Second
		// shortcut: not measured; idle connections only save a handshake
		// when several references of one CVE share a host.
		idleTimeout = 30 * time.Second
		// Caps what a hostile host can make us buffer before the body;
		// Go's default is 10 MiB. shortcut: not measured against real
		// advisory hosts, revisit if one fails on header size.
		maxHeaderBytes = 64 << 10
		// shortcut: not measured; it only bounds the idle connections kept
		// for reuse, never the fetches in flight.
		maxIdleConns = 16
	)
	dialer := &net.Dialer{Timeout: dialTimeout, Control: safeControl}
	return &Fetcher{
		cfg:   cfg,
		cache: newCache(cfg.CacheTTL),
		log:   log,
		http: &http.Client{
			Timeout:       cfg.Timeout, // covers connect, redirects and reading the body
			CheckRedirect: checkRedirect,
			Transport: &http.Transport{
				DialContext: dialer.DialContext,
				// No proxy: a proxy would make every connection go to the
				// proxy's address and hide the real destination from the
				// dial-time check.
				Proxy:                  nil,
				TLSHandshakeTimeout:    tlsTimeout,
				ResponseHeaderTimeout:  cfg.Timeout,
				MaxResponseHeaderBytes: maxHeaderBytes,
				MaxIdleConns:           maxIdleConns,
				IdleConnTimeout:        idleTimeout,
			},
		},
	}
}

// Advisories fetches the most useful references of a CVE. It returns only
// the pages it could read; with none, the caller works from the CVE's own
// description and scores the result as lower quality.
func (f *Fetcher) Advisories(ctx context.Context, refs []cve.Reference, vendor string) []cve.Document {
	var docs []cve.Document
	for i, c := range rank(refs, vendor) {
		if i == f.cfg.MaxRefs || ctx.Err() != nil {
			break
		}
		doc, err := f.Fetch(ctx, c.url)
		if errors.Is(err, errNotFound) {
			f.log.Debug("no such page", "url", c.url)
			continue
		}
		if err != nil {
			f.log.Warn("advisory fetch failed", "url", c.url, "err", err)
			if f.OnFailure != nil {
				f.OnFailure()
			}
			continue
		}
		doc.VendorEvidence = c.evidence
		docs = append(docs, doc)
	}
	return docs
}

// errNotFound is Fetch's error for a 404.
var errNotFound = errors.New("page not found")

// Fetch downloads one page and returns its sanitised text.
func (f *Fetcher) Fetch(ctx context.Context, rawURL string) (cve.Document, error) {
	u, err := validateURL(rawURL)
	if err != nil {
		return cve.Document{}, err
	}
	if doc, ok := f.cache.get(rawURL); ok {
		return doc, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return cve.Document{}, err
	}
	req.Header.Set("User-Agent", f.cfg.UserAgent)
	req.Header.Set("Accept", "text/html, text/plain")
	resp, err := f.http.Do(req)
	if err != nil {
		return cve.Document{}, fmt.Errorf("fetch %s: %w", u.Hostname(), err)
	}
	defer func() { _ = resp.Body.Close() }() // read only: a close error loses nothing
	if resp.StatusCode == http.StatusNotFound {
		return cve.Document{}, fmt.Errorf("fetch %s: %w", u.Hostname(), errNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		return cve.Document{}, fmt.Errorf("fetch %s: status %d", u.Hostname(), resp.StatusCode)
	}
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mediaType != "text/html" && mediaType != "text/plain" {
		// shortcut: PDFs and other formats are skipped, add a PDF-to-text step when vendors that publish PDF advisories matter.
		return cve.Document{}, fmt.Errorf("fetch %s: unsupported content type %q", u.Hostname(), mediaType)
	}
	// A page larger than the cap is cut, not rejected: the advisory text is
	// near the top and the rest is usually boilerplate.
	body := io.LimitReader(resp.Body, f.cfg.MaxBytes)
	var text string
	if mediaType == "text/html" {
		text, err = HTMLToText(body)
	} else {
		var b []byte
		b, err = io.ReadAll(body)
		text = string(b)
	}
	if err != nil {
		return cve.Document{}, fmt.Errorf("fetch %s: read body: %w", u.Hostname(), err)
	}
	text = Sanitize(text, f.cfg.MaxChars)
	if strings.TrimSpace(text) == "" {
		// Usually a page that only renders with JavaScript.
		return cve.Document{}, fmt.Errorf("fetch %s: page has no readable text", u.Hostname())
	}
	sum := sha256.Sum256([]byte(text))
	doc := cve.Document{URL: rawURL, Text: text, Hash: hex.EncodeToString(sum[:]), FetchedAt: time.Now().UTC()}
	f.cache.put(rawURL, doc)
	return doc, nil
}
