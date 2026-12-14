// `eval pairs`: put the same-package question to a model for each row of eval/name_pairs.json and count how many answers match the expected one.
// It calls the same prompt, schema and quote check as the worker (triage.Pipeline.SamePackages), one row per call.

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
	"cvetriage/internal/triage"
)

type namePair struct {
	Product   string `json:"product"`
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Expect    string `json:"expect"`
	Text      string `json:"text"`
	FirstWord bool   `json:"first_word"` // the worker finds this package only by its first word (see match.Inventory.Candidates)
}

func runPairs(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("pairs", flag.ContinueOnError)
	model := fs.String("model", "", "model name (required)")
	baseURL := fs.String("base-url", "http://localhost:11434/v1", "OpenAI-compatible endpoint")
	apiKey := fs.String("api-key", os.Getenv("LLM_API_KEY"), "API key, if the endpoint needs one")
	path := fs.String("pairs", "eval/name_pairs.json", "name pairs with the expected answer")
	effort := fs.String("reasoning-effort", "", `sent as reasoning_effort when set; "none" turns thinking off`)
	timeout := fs.Duration("timeout", 5*time.Minute, "per-call timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *model == "" {
		return fmt.Errorf("-model is required")
	}
	b, err := os.ReadFile(*path)
	if err != nil {
		return err
	}
	var file struct {
		Status string     `json:"status"`
		Pairs  []namePair `json:"pairs"`
	}
	if err := json.Unmarshal(b, &file); err != nil {
		return fmt.Errorf("%s: %w", *path, err)
	}
	client := llm.New(config.LLM{BaseURL: *baseURL, Model: *model, APIKey: *apiKey, Timeout: *timeout, MaxTokens: maxTokens, ReasoningEffort: *effort}, nil)
	var in, outTok, calls int
	var took time.Duration
	client.OnUsage = func(i, o int) { in, outTok = in+i, outTok+o }
	// Each row is its own advisory text, so each row is one CVE here.
	count := func(c triage.Call) {
		if c.Outcome == triage.OutcomeCalled {
			calls++
			took += c.Duration
		}
	}
	right, wrongYes, rejected, onRecheck := scorePairs(ctx, triage.New(triage.Deps{LLM: client}, triage.Options{Observe: count}), file.Pairs, out)
	_, _ = fmt.Fprintf(out, "%s on %d pairs (%s): %d right; %d wrong \"yes\" (the answer that can link a package that is not ours); %d review from a rejected first \"yes\", %d linked on recheck\n",
		*model, len(file.Pairs), file.Status, right, wrongYes, rejected, onRecheck)
	if n := len(file.Pairs); n > 0 {
		_, _ = fmt.Fprintf(out, "%d calls (%.2f a row), %d tokens in, %d out, %.1f s of model time\n", calls, float64(calls)/float64(n), in, outTok, took.Seconds())
	}
	return ctx.Err()
}

// scorePairs asks about every pair and prints one line each. wrongYes
// counts a "yes" where "no" or "unclear" was expected; rejected counts the
// first "yes" answers the package-context check sent to review, and
// onRecheck those it rejected that a clean recheck "yes" linked.
func scorePairs(ctx context.Context, p *triage.Pipeline, pairs []namePair, out io.Writer) (right, wrongYes, rejected, onRecheck int) {
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "product\tpackage\texpected\tgot\tnote")
	for _, row := range pairs {
		c := []cve.NameCheck{{Product: row.Product, Ecosystem: row.Ecosystem, Package: row.Package, FirstWord: row.FirstWord}}
		_ = p.SamePackages(ctx, c, []triage.Source{{Name: "advisory", Text: row.Text}}) // a failed call leaves the check unclear, with the call in its note
		got, note := c[0].Verdict, c[0].Note
		switch got {
		case row.Expect:
			right++
		case "yes":
			wrongYes++
		}
		if triage.RejectedFirstYes(c[0]) {
			rejected++
		}
		if got == "yes" && c[0].By == triage.LinkedOnRecheck {
			onRecheck++
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s (%s)\t%s\t%s\t%s\n", row.Product, row.Package, row.Ecosystem, row.Expect, got, note)
	}
	_ = tw.Flush()
	return right, wrongYes, rejected, onRecheck
}
