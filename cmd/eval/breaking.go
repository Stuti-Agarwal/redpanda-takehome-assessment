// `eval breaking`: run the breaking-change verdict on each row of eval/breaking_rows.json and count how many match the expected one.
// The release notes are the recorded ones in the file, so only the model is called; rules, quote check and combination are the worker's own (triage.Pipeline.Breaking).

package main

import (
	"context"
	"encoding/json"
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

type breakingRow struct {
	Ecosystem  string       `json:"ecosystem"`
	Package    string       `json:"package"`
	From       string       `json:"from"`
	To         string       `json:"to"`
	Repository string       `json:"repository"`
	Expect     cve.Breaking `json:"expect"`
	Notes      string       `json:"notes"`
}

// recordedNotes serves a row's recorded release notes in place of a fetch.
type recordedNotes string

func (n recordedNotes) Advisories(_ context.Context, refs []cve.Reference, _ string) []cve.Document {
	if n == "" || len(refs) == 0 {
		return nil
	}
	return []cve.Document{{URL: refs[0].URL, Text: string(n)}}
}

func runBreaking(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("breaking", flag.ContinueOnError)
	model := fs.String("model", "", "model name; empty scores the version rules alone")
	baseURL := fs.String("base-url", "http://localhost:11434/v1", "OpenAI-compatible endpoint")
	apiKey := fs.String("api-key", os.Getenv("LLM_API_KEY"), "API key, if the endpoint needs one")
	path := fs.String("rows", "eval/breaking_rows.json", "package bumps with the expected verdict")
	effort := fs.String("reasoning-effort", "", `sent as reasoning_effort when set; "none" turns thinking off`)
	timeout := fs.Duration("timeout", 5*time.Minute, "per-call timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	b, err := os.ReadFile(*path)
	if err != nil {
		return err
	}
	var file struct {
		Status string        `json:"status"`
		Rows   []breakingRow `json:"rows"`
	}
	if err := json.Unmarshal(b, &file); err != nil {
		return fmt.Errorf("%s: %w", *path, err)
	}
	var client triage.LLM
	if *model != "" {
		client = llm.New(config.LLM{BaseURL: *baseURL, Model: *model, APIKey: *apiKey, Timeout: *timeout, MaxTokens: 1024, ReasoningEffort: *effort}, nil)
	}
	right, wrongNo := scoreBreaking(ctx, client, file.Rows, out)
	_, _ = fmt.Fprintf(out, "%s on %d rows (%s): %d right; %d wrong \"no\" (the answer that allows a pull request)\n",
		map[bool]string{true: "rules alone", false: *model}[*model == ""], len(file.Rows), file.Status, right, wrongNo)
	return ctx.Err()
}

// scoreBreaking prints one line per row. With a nil model the release
// notes are not read. wrongNo counts a "no" where anything else was expected.
func scoreBreaking(ctx context.Context, model triage.LLM, rows []breakingRow, out io.Writer) (right, wrongNo int) {
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "package\tstep\texpected\tgot\tby\tlast reason")
	for _, row := range rows {
		hit := cve.AssetHit{Name: row.Package, Package: row.Package, Ecosystem: row.Ecosystem, Version: row.From, Repo: "eval", Source: "eval"}
		p := triage.New(triage.Deps{LLM: model, Fetcher: recordedNotes(row.Notes),
			Vulns: osv.NewIndex([]osv.Vuln{{Repo: "eval", Source: "eval", Package: row.Package, CVEs: []string{"CVE-0000-0000"}, Repository: row.Repository}}),
		}, triage.Options{ReleaseNotes: model != nil})
		got, _ := p.Breaking(ctx, "CVE-0000-0000", hit, row.To) // a failed call is in the last reason
		switch got.Breaking {
		case row.Expect:
			right++
		case cve.BreakNo:
			wrongNo++
		}
		reason := got.BreakingReasons[len(got.BreakingReasons)-1]
		if len(reason) > 110 {
			reason = reason[:110] + "..."
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s to %s\t%s\t%s\t%s\t%s\n", row.Package, row.From, row.To, row.Expect, got.Breaking, got.BreakingDecidedBy, reason)
	}
	_ = tw.Flush()
	return right, wrongNo
}
