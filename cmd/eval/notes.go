// `eval notes`: run the release-notes fix question on each row of eval/notes_rows.json and count how many match the release a reader named.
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
	"text/tabwriter"
	"time"

	"cvetriage/internal/config"
	"cvetriage/internal/cve"
	"cvetriage/internal/llm"
	"cvetriage/internal/osv"
	"cvetriage/internal/triage"
)

type notesRow struct {
	CVE        string `json:"cve"`
	Repository string `json:"repository"` // a key of pages
	Expect     string `json:"expect"`     // the release that fixes the CVE; "" when the page names none
	Why        string `json:"why"`        // the reader's reason for Expect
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
	client := llm.New(config.LLM{BaseURL: *baseURL, Model: *model, APIKey: *apiKey, Timeout: *timeout, MaxTokens: 1024, ReasoningEffort: *effort}, nil)
	right, wrong, review := scoreNotes(ctx, client, file.Pages, file.Rows, out)
	fmt.Fprintf(out, "%s on %d rows (%s): %d right; %d wrong release (the answer that can clear an asset); %d sent to review where a release was expected\n",
		*model, len(file.Rows), file.Status, right, wrong, review)
	return ctx.Err()
}

// scoreNotes prints one line per row. wrong counts a release other than the
// expected one; review counts no release where one was expected.
func scoreNotes(ctx context.Context, model triage.LLM, pages map[string]notesPage, rows []notesRow, out io.Writer) (right, wrong, review int) {
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "cve\trepository\texpected\tgot\twhy not")
	for _, row := range rows {
		hit := cve.AssetHit{Name: row.Repository, Package: row.Repository, Ecosystem: "eval", Repo: "eval", Source: "eval"}
		p := triage.New(triage.Deps{LLM: model, Fetcher: recordedNotes(pages[row.Repository].Text),
			Vulns: osv.NewIndex([]osv.Vuln{{Repo: "eval", Source: "eval", Package: row.Repository, CVEs: []string{row.CVE}, Repository: row.Repository}}),
		}, triage.Options{ReleaseNotes: true})
		got, why := p.FixFromNotes(ctx, row.CVE, hit)
		switch {
		case got == row.Expect:
			right++
		case got != "":
			wrong++
		default:
			review++
		}
		if len(why) > 110 {
			why = why[:110] + "..."
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", row.CVE, row.Repository, row.Expect, got, why)
	}
	tw.Flush()
	return right, wrong, review
}
