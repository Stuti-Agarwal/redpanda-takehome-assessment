// `eval notes`: run the release-notes fix question on each row of eval/notes_rows.json and count how many match the releases a reader named.
// The releases pages are the recorded ones in the file, so only the model is called; the cut, the guards and the cache are the worker's own (triage.Pipeline.FixFromNotes).

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"cvetriage/internal/config"
	"cvetriage/internal/cve"
	"cvetriage/internal/llm"
	"cvetriage/internal/osv"
	"cvetriage/internal/triage"
)

type notesRow struct {
	CVE        string   `json:"cve"`
	Repository string   `json:"repository"` // a key of pages
	Expect     []string `json:"expect"`     // every release whose notes say it fixes the CVE, a backport to an older line included; empty when none does
	Why        string   `json:"why"`        // the reader's reason for Expect
}

// notesPage is a releases page as the worker's fetcher returned it.
type notesPage struct {
	URL     string `json:"url"`
	Fetched string `json:"fetched"`
	Text    string `json:"text"`
}

func runNotes(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("notes", flag.ContinueOnError)
	model := fs.String("model", "", "model name (required)")
	baseURL := fs.String("base-url", "http://localhost:11434/v1", "OpenAI-compatible endpoint")
	apiKey := fs.String("api-key", os.Getenv("LLM_API_KEY"), "API key, if the endpoint needs one")
	path := fs.String("rows", "eval/notes_rows.json", "releases pages with the release that fixes each CVE")
	effort := fs.String("reasoning-effort", "", `sent as reasoning_effort when set; "none" turns thinking off`)
	timeout := fs.Duration("timeout", 5*time.Minute, "per-call timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *model == "" {
		return errors.New("notes: -model is required")
	}
	b, err := os.ReadFile(*path)
	if err != nil {
		return err
	}
	var file struct {
		Status string               `json:"status"`
		Pages  map[string]notesPage `json:"pages"`
		Rows   []notesRow           `json:"rows"`
	}
	if err := json.Unmarshal(b, &file); err != nil {
		return fmt.Errorf("%s: %w", *path, err)
	}
	client := llm.New(config.LLM{BaseURL: *baseURL, Model: *model, APIKey: *apiKey, Timeout: *timeout, MaxTokens: maxTokens, ReasoningEffort: *effort}, nil)
	right, wrong, missed, review := scoreNotes(ctx, client, file.Pages, file.Rows, out)
	_, _ = fmt.Fprintf(out, "%s on %d rows (%s): %d right; %d with a release not expected (the answer that can clear an asset); %d with some expected releases missing; %d sent to review where a release was expected\n",
		*model, len(file.Rows), file.Status, right, wrong, missed, review)
	return ctx.Err()
}

// scoreNotes prints one line per row, comparing the set of releases got with
// the set expected. wrong counts a release not expected (the answer that can
// clear an asset); missed counts some expected releases but not all (an asset
// on a missed line stays affected or goes to review); review counts none
// where one was expected.
func scoreNotes(ctx context.Context, model triage.LLM, pages map[string]notesPage, rows []notesRow, out io.Writer) (right, wrong, missed, review int) {
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "cve\trepository\texpected\tgot\twhy not")
	for _, row := range rows {
		hit := cve.AssetHit{Name: row.Repository, Package: row.Repository, Ecosystem: "eval", Repo: "eval", Source: "eval"}
		p := triage.New(triage.Deps{LLM: model, Fetcher: recordedNotes(pages[row.Repository].Text),
			Vulns: osv.NewIndex([]osv.Vuln{{Repo: "eval", Source: "eval", Package: row.Repository, CVEs: []string{row.CVE}, Repository: row.Repository}}),
		}, triage.Options{ReleaseNotes: true})
		got, why, err := p.FixFromNotes(ctx, row.CVE, hit)
		if err != nil {
			why += ": " + err.Error()
		}
		unexpected := slices.ContainsFunc(got, func(r string) bool { return !slices.Contains(row.Expect, r) })
		switch {
		case unexpected:
			wrong++
		case len(got) == len(row.Expect): // got holds no duplicates
			right++
		case len(got) > 0:
			missed++
		default:
			review++
		}
		if len(why) > 110 {
			why = why[:110] + "..."
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", row.CVE, row.Repository, strings.Join(row.Expect, ","), strings.Join(got, ","), why)
	}
	_ = tw.Flush()
	return right, wrong, missed, review
}
