// `eval pages` records, once, what the worker's own fetcher (internal/fetch) returns for each scored row's references, one file per CVE.
// `eval score -pages DIR` then serves those files in place of a fetch (pageDir), so a run reads the pages production would and makes no request.
// Keep the directory outside the repository: the pages are other people's text and are not committed.

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"cvetriage/internal/config"
	"cvetriage/internal/cve"
	"cvetriage/internal/fetch"
	"cvetriage/internal/triage"
)

// page is a cve.Document with its text, which Document leaves out of JSON.
type page struct {
	cve.Document
	Text string `json:"text"`
}

// pagesFile is dir/<CVE id>.json; the id is checked so a label cannot name
// a path outside dir.
func pagesFile(dir, id string) (string, error) {
	if !cve.ValidID(id) {
		return "", fmt.Errorf("%q is not a CVE id", id)
	}
	return filepath.Join(dir, id+".json"), nil
}

// savePages writes what the fetcher returned for one CVE. No pages is
// written too ("[]"), so a replay knows the fetch found nothing.
func savePages(dir, id string, docs []cve.Document) error {
	path, err := pagesFile(dir, id)
	if err != nil {
		return err
	}
	ps := make([]page, len(docs))
	for i, d := range docs {
		ps[i] = page{d, d.Text}
	}
	b, err := json.MarshalIndent(ps, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

func loadPages(dir, id string) ([]cve.Document, error) {
	path, err := pagesFile(dir, id)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var ps []page
	if err := json.Unmarshal(b, &ps); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	docs := make([]cve.Document, len(ps))
	for i, p := range ps {
		docs[i] = p.Document
		docs[i].Text = p.Text
	}
	return docs, nil
}

// pageDir serves recorded pages. id is the CVE being run: eval runs one
// CVE at a time, so runScore sets it before each run.
type pageDir struct{ dir, id string }

func (d *pageDir) Advisories(context.Context, []cve.Reference, string) []cve.Document {
	docs, _ := loadPages(d.dir, d.id) // runScore checked every row's file before the run
	return docs
}

// runPages records the pages of every scored row, one row and so one
// request at a time. The FETCH_* variables apply as in the worker
// (FETCH_MAX_REFS=1 records one page per row).
func runPages(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("pages", flag.ContinueOnError)
	dir := fs.String("dir", "", "directory to write the pages to (required); keep it outside the repository")
	labelsPath := fs.String("labels", "eval/labels.json", "labelled CVEs")
	samples := fs.String("samples", defaultSamples, "recorded NVD responses holding the labelled CVEs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return fmt.Errorf("-dir is required")
	}
	lf, err := readLabels(*labelsPath)
	if err != nil {
		return err
	}
	rows, _, _, _, _, err := lf.pick("all")
	if err != nil {
		return err
	}
	records, err := readRecords(*samples)
	if err != nil {
		return err
	}
	// The worker's settings and defaults; eval opens no database.
	cfg, err := config.LoadWorker(func(k string) string {
		if k == "DATABASE_URL" {
			return "unused"
		}
		return os.Getenv(k)
	})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*dir, 0o755); err != nil {
		return err
	}
	f := fetch.New(cfg.Fetch, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "cve\tpages\ttext bytes\tseconds\turls") // tw buffers; Flush below returns a write error
	pages, size, seconds := 0, 0, 0.0
	for _, l := range rows {
		rec, ok := records[l.CVEID]
		if !ok {
			return fmt.Errorf("%s is labelled but not in %s", l.CVEID, *samples)
		}
		start := time.Now()
		docs := f.Advisories(ctx, rec.References, triage.FirstVendor(rec))
		secs := time.Since(start).Seconds()
		if ctx.Err() != nil { // a cut-short fetch must not be saved as "no page"
			return ctx.Err()
		}
		if err := savePages(*dir, l.CVEID, docs); err != nil {
			return err
		}
		n, urls := 0, make([]string, len(docs))
		for i, d := range docs {
			n, urls[i] = n+len(d.Text), d.URL
		}
		pages, size, seconds = pages+len(docs), size+n, seconds+secs
		_, _ = fmt.Fprintf(tw, "%s\t%d\t%d\t%.1f\t%s\n", l.CVEID, len(docs), n, secs, strings.Join(urls, " "))
	}
	_, _ = fmt.Fprintf(tw, "total: %d rows, %d pages, %d bytes of text, %.1f s fetching\n", len(rows), pages, size, seconds)
	return tw.Flush()
}
