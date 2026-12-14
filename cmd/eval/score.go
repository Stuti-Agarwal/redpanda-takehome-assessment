// Labelled evaluation: `eval score` runs the real pipeline over the CVEs in eval/labels.json and compares each result with its label.
// It prints accuracy per field, a priority confusion table and every mismatch. Advisory pages are read only with -pages, from the files `eval pages` recorded (pages.go), so a run is repeatable.
// The lane label is not scored here: lanes are decided by the Connect mapping, which connect/tests/enrich_route_test.yaml covers.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"cvetriage/internal/cve"
	"cvetriage/internal/match"
	"cvetriage/internal/triage"
)

const statusReviewed = "reviewed"

// labelFile is eval/labels.json.
type labelFile struct {
	Status string  `json:"status"`
	Labels []label `json:"labels"`
	// Split names the scored rows held back as the test set. Every other
	// scored row is dev: prompts are tuned on dev and test is run once.
	Split struct {
		Test []string `json:"test"`
	} `json:"split"`
}

// minScored is the smallest evaluation set a headline accuracy is printed
// for. Below it one CVE moves a field by more than two points.
const minScored = 50

// pick returns the labels of one split ("dev", "test" or "all") and the
// row counts of the whole file. Lane-only rows are in no split.
func (lf labelFile) pick(split string) (rows []label, scored, laneOnly, dev, test int, err error) {
	if split != "all" && split != "dev" && split != "test" {
		return nil, 0, 0, 0, 0, fmt.Errorf("-split must be all, dev or test, got %q", split)
	}
	for _, l := range lf.Labels {
		if l.Lane == "ignored" {
			laneOnly++
			continue
		}
		scored++
		in := "dev"
		if slices.Contains(lf.Split.Test, l.CVEID) {
			in = "test"
			test++
		} else {
			dev++
		}
		if split == "all" || split == in {
			rows = append(rows, l)
		}
	}
	return rows, scored, laneOnly, dev, test, nil
}

// testSplit draws the test list by split.rule in eval/labels.json: scored
// rows grouped by (known exploited, labelled priority), each group sorted by
// CVE id as text, and the second of every three in a group is test.
// kev holds the cisaExploitAdd flag of each recorded NVD record. The ids come
// back sorted as text, the order the file lists them in.
func testSplit(labels []label, kev map[string]bool) []string {
	groups := map[string][]string{}
	for _, l := range labels {
		if l.Lane != "ignored" {
			k := fmt.Sprint(kev[l.CVEID], l.Priority)
			groups[k] = append(groups[k], l.CVEID)
		}
	}
	var test []string
	for _, ids := range groups {
		slices.Sort(ids)
		for i := 1; i < len(ids); i += 3 {
			test = append(test, ids[i])
		}
	}
	slices.Sort(test)
	return test
}

// runSplit prints the test list split.rule gives, as the JSON split.test
// holds, so a relabelling rewrites the list instead of hand-editing it.
func runSplit(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("split", flag.ContinueOnError)
	labelsPath := fs.String("labels", "eval/labels.json", "labelled CVEs")
	samples := fs.String("samples", defaultSamples, "recorded NVD responses holding the labelled CVEs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	lf, err := readLabels(*labelsPath)
	if err != nil {
		return err
	}
	records, err := readRecords(*samples)
	if err != nil {
		return err
	}
	kev := map[string]bool{}
	for id, r := range records {
		kev[id] = r.Signals.KEV
	}
	b, err := json.Marshal(testSplit(lf.Labels, kev))
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, string(b))
	return err
}

// defaultSamples are the recorded NVD responses that hold every labelled CVE.
const defaultSamples = "seed/nvd_demo.json,seed/nvd_sample.json,eval/nvd_eval.json"

// readLabels reads a labels file (eval/labels.json or a copy of it).
func readLabels(path string) (labelFile, error) {
	var lf labelFile
	b, err := os.ReadFile(path)
	if err != nil {
		return lf, err
	}
	if err := json.Unmarshal(b, &lf); err != nil {
		return lf, fmt.Errorf("decode %s: %w", path, err)
	}
	return lf, nil
}

// readRecords loads the comma-separated recorded NVD responses, by CVE id.
func readRecords(samples string) (map[string]cve.Record, error) {
	records := map[string]cve.Record{}
	for _, path := range strings.Split(samples, ",") {
		recs, err := loadRecords(path)
		if err != nil {
			return nil, err
		}
		for _, rec := range recs {
			records[rec.ID] = rec
		}
	}
	return records, nil
}

// label is what a careful reader says the right answer is for one CVE.
// A lane of "ignored" means the worker never sees the record, so the
// triage fields are empty and the label is not scored.
type label struct {
	CVEID         string   `json:"cve_id"`
	Lane          string   `json:"lane"`
	AssetClass    string   `json:"asset_class"`
	Vendor        string   `json:"vendor"`
	Product       string   `json:"product"`
	InInventory   bool     `json:"in_inventory"`
	Assets        []string `json:"assets"`
	Affected      string   `json:"affected"`
	FixedVersions []string `json:"fixed_versions"`
	Priority      string   `json:"priority"`
	Remediation   string   `json:"remediation"` // an action, or "none"
	// Acceptable lists, per field, every answer that counts as right when
	// more than one is defensible. A field not listed must equal the label.
	Acceptable map[string][]string `json:"acceptable"`
}

// fields are scored in this order. "priority" is an exact match;
// "priority (acceptable)" also allows the label's acceptable list.
var fields = []string{"asset_class", "vendor", "product", "in_inventory", "assets", "affected",
	"fixed_versions", "priority", "priority (acceptable)", "remediation"}

// outcome is one pipeline run: the result, or why there is none.
type outcome struct {
	res cve.Result
	err error
}

type mismatch struct{ id, field, want, got string }

type report struct {
	scored     int
	right      map[string]int
	confusion  map[[2]string]int // {labelled, got} -> count
	mismatches []mismatch
}

// score compares results with labels. A CVE with no usable result (an
// error, or a failed extraction) counts as wrong on every field.
func score(labels []label, got map[string]outcome) report {
	r := report{right: map[string]int{}, confusion: map[[2]string]int{}}
	for _, l := range labels {
		if l.Lane == "ignored" {
			continue
		}
		r.scored++
		o := got[l.CVEID]
		if o.err != nil || o.res.Status == cve.StatusExtractionFailed || o.res.CVEID == "" {
			why := string(o.res.Status)
			if o.err != nil {
				why = "error: " + o.err.Error()
			}
			r.confusion[[2]string{l.Priority, "none"}]++
			r.mismatches = append(r.mismatches, mismatch{l.CVEID, "(all)", "a result", why})
			continue
		}
		res := o.res
		action := "none"
		if res.Remediation != nil {
			action = string(res.Remediation.Action)
		}
		names := make([]string, len(res.Match.Assets))
		for i, a := range res.Match.Assets {
			names[i] = a.Name
		}
		answers := map[string][2]string{ // field -> {labelled, got}
			"asset_class":    {l.AssetClass, string(res.AssetClass)},
			"vendor":         {norm(l.Vendor), norm(res.Extraction.Vendor)},
			"product":        {norm(l.Product), norm(res.Extraction.Product)},
			"in_inventory":   {fmt.Sprint(l.InInventory), fmt.Sprint(res.Match.InInventory)},
			"assets":         {set(l.Assets), set(names)},
			"affected":       {l.Affected, string(res.Match.Affected)},
			"fixed_versions": {set(l.FixedVersions), set(res.Extraction.FixedVersions)},
			"priority":       {l.Priority, string(res.Decision.Priority)},
			"remediation":    {l.Remediation, action},
		}
		for field, a := range answers {
			ok := a[0] == a[1]
			if field != "priority" { // "priority" stays an exact match
				// Names are compared in normalised form, so the acceptable
				// names must be normalised the same way.
				name := field == "vendor" || field == "product"
				ok = ok || slices.ContainsFunc(l.Acceptable[field], func(s string) bool {
					return s == a[1] || name && norm(s) == a[1]
				})
			}
			if ok {
				r.right[field]++
			} else if field != "priority" {
				r.mismatches = append(r.mismatches, mismatch{l.CVEID, field, a[0], a[1]})
			}
		}
		p := answers["priority"]
		if p[0] == p[1] || slices.Contains(l.Acceptable["priority"], p[1]) {
			r.right["priority (acceptable)"]++
		} else {
			r.mismatches = append(r.mismatches, mismatch{l.CVEID, "priority", p[0], p[1]})
		}
		r.confusion[[2]string{p[0], p[1]}]++
	}
	sort.Slice(r.mismatches, func(i, j int) bool {
		a, b := r.mismatches[i], r.mismatches[j]
		return a.id < b.id || a.id == b.id && a.field < b.field
	})
	return r
}

// withhold drops the accuracy of a run that scores too few rows to quote,
// whatever -split or -only chose; the counts and mismatches still print.
func (r *report) withhold(out io.Writer) {
	if r.scored < minScored {
		_, _ = fmt.Fprintf(out, "\nNO ACCURACY PRINTED: this run scores %d rows and %d are needed.\n", r.scored, minScored)
		r.right = nil
	}
}

// print writes the report. While the labels are a draft every run says so
// before any number, so a figure cannot be quoted without the caveat.
func (r report) print(w io.Writer, status string) {
	if status != statusReviewed {
		_, _ = fmt.Fprintf(w, "LABELS ARE DRAFT (status: %q). These numbers are a first reading, not a result.\n\n", status)
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if r.right != nil {
		_, _ = fmt.Fprintln(tw, "field\tright")
		for _, f := range fields {
			_, _ = fmt.Fprintf(tw, "%s\t%s\n", f, pct(r.right[f], r.scored))
		}
	}
	_, _ = fmt.Fprintln(tw, "\npriority: labelled (rows) against the pipeline's answer (columns)")
	cols := []string{"P1", "P2", "P3", "P4", "none"}
	_, _ = fmt.Fprintln(tw, "\t"+strings.Join(cols, "\t"))
	for _, want := range cols[:4] {
		row := want
		for _, got := range cols {
			row += fmt.Sprintf("\t%d", r.confusion[[2]string{want, got}])
		}
		_, _ = fmt.Fprintln(tw, row)
	}
	_, _ = fmt.Fprintln(tw, "\nmismatches\ncve\tfield\tlabelled\tgot")
	for _, m := range r.mismatches {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", m.id, m.field, m.want, m.got)
	}
	_ = tw.Flush()
}

// norm compares names the way the inventory does: case and punctuation
// do not matter.
func norm(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, strings.ToLower(s))
}

// set renders a list so that order and repeats do not matter.
func set(items []string) string {
	s := slices.Clone(items)
	sort.Strings(s)
	return strings.Join(slices.Compact(s), ",")
}

func runScore(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("score", flag.ContinueOnError)
	model := fs.String("model", "", "model name (required)")
	baseURL := fs.String("base-url", "http://localhost:11434/v1", "OpenAI-compatible endpoint")
	apiKey := fs.String("api-key", os.Getenv("LLM_API_KEY"), "API key, if the endpoint needs one")
	labelsPath := fs.String("labels", "eval/labels.json", "labelled CVEs")
	samples := fs.String("samples", defaultSamples, "recorded NVD responses holding the labelled CVEs")
	split := fs.String("split", "all", "which scored rows to run: all, dev or test")
	only := fs.String("only", "", "run only these CVE ids (comma separated), for a quick screen; accuracy on so few rows is not a result")
	save := fs.String("save", "", "write every result to this JSON file, so a run can be scored again without the model")
	load := fs.String("load", "", "score the results in this file (written by -save) instead of calling the model")
	redecide := fs.Bool("redecide", false, "with -load: run only the decide step again on the loaded results, to compare deciders on one extraction")
	decider := fs.String("decider", "model", "who picks the priority in multi mode: model, rules, systemone:<decision model> (choose a label) or systemone-score:<decision model> (place on the ordered scale)")
	inventory := fs.String("inventory", "seed/inventory.json", "software inventory")
	pagesDir := fs.String("pages", "", "read advisory pages from this directory, recorded by eval pages; empty reads none")
	m := modelFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *model == "" {
		return fmt.Errorf("-model is required")
	}
	if err := m.check(); err != nil {
		return err
	}
	lf, err := readLabels(*labelsPath)
	if err != nil {
		return err
	}
	rows, scored, laneOnly, dev, test, err := lf.pick(*split)
	if err != nil {
		return err
	}
	if *only != "" {
		keep := strings.Split(*only, ",")
		rows = slices.DeleteFunc(rows, func(l label) bool { return !slices.Contains(keep, l.CVEID) })
	}
	var fetcher triage.Fetcher = noFetch{}
	pages := &pageDir{dir: *pagesDir}
	if *pagesDir != "" {
		for _, l := range rows { // fail before any model call, not mid-run
			if _, err := loadPages(*pagesDir, l.CVEID); err != nil {
				return fmt.Errorf("%w (record the pages with: eval pages -dir %s)", err, *pagesDir)
			}
		}
		fetcher = pages
	}
	inv, err := match.Load(*inventory)
	if err != nil {
		return err
	}
	records, err := readRecords(*samples)
	if err != nil {
		return err
	}

	client, used := m.client(*baseURL, *model, *apiKey)
	steps := &stepStats{}
	decide, err := deciderFor(*decider, *baseURL)
	if err != nil {
		return err
	}
	p := triage.New(triage.Deps{LLM: client, Fetcher: fetcher, KEV: never{}, Seen: never{}, Inventory: inv},
		triage.Options{
			MaxRepairs: maxRepairs,
			Mode:       *m.mode,
			Model:      client.Model(),
			Observe:    steps.observe,
			Decide:     decide,
		})
	got := map[string]outcome{}
	calls, seconds := 0, 0.0
	saved := map[string]cve.Result{}
	if *load != "" {
		b, err := os.ReadFile(*load)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &saved); err != nil {
			return fmt.Errorf("decode %s: %w", *load, err)
		}
	}
	for _, l := range rows {
		if res, ok := saved[l.CVEID]; ok || *load != "" {
			if !ok {
				return fmt.Errorf("%s is not in %s", l.CVEID, *load)
			}
			if *redecide && (res.Status == cve.StatusPublished || res.Status == cve.StatusReview) {
				start := time.Now()
				res.Decision = p.Redecide(ctx, records[l.CVEID], res)
				res.ModelCalls, res.ModelSeconds = 1, time.Since(start).Seconds()
				fmt.Fprintf(os.Stderr, "%s %s by %s (%.1fs)\n", l.CVEID, res.Decision.Priority, res.Decision.DecidedBy, res.ModelSeconds)
				saved[l.CVEID] = res
			}
			got[l.CVEID] = outcome{res: res}
			calls, seconds = calls+res.ModelCalls, seconds+res.ModelSeconds
			continue
		}
		rec, ok := records[l.CVEID]
		if !ok {
			return fmt.Errorf("%s is labelled but not in %s", l.CVEID, *samples)
		}
		pages.id = l.CVEID
		res, _, err := p.Run(ctx, rec)
		got[l.CVEID] = outcome{res, err}
		saved[l.CVEID] = res
		calls, seconds = calls+res.ModelCalls, seconds+res.ModelSeconds
		fmt.Fprintf(os.Stderr, "%s %s %s (%d calls, %.0fs)\n", l.CVEID, res.Decision.Priority, res.Status, res.ModelCalls, res.ModelSeconds)
	}
	if *save != "" {
		b, _ := json.MarshalIndent(saved, "", " ")
		if err := os.WriteFile(*save, b, 0o644); err != nil {
			return err
		}
	}
	_, _ = fmt.Fprintf(out, "rows: %d scored, %d lane-only, %d dev, %d test\n", scored, laneOnly, dev, test)
	_, _ = fmt.Fprintf(out, "model %s, mode %s, split %s, prompts %s, decider %s, pages %q: %d CVEs run\n", client.Model(), *m.mode, *split, promptVersion(*m.mode), *decider, *pagesDir, len(got))
	if n := len(got); n > 0 {
		_, _ = fmt.Fprintf(out, "per CVE: %.1f calls, %d tokens in, %d tokens out, %.1f s; estimated cost per 1,000 CVEs: %s\n",
			float64(calls)/float64(n), used.in/n, used.out/n, seconds/float64(n), m.cost(*used, n))
	}
	_, _ = fmt.Fprintf(out, "extraction: %s of first answers passed validation, %d repair calls, %d answers were not valid JSON\n",
		pct(steps.first-steps.firstInvalid, steps.first), steps.repairs, steps.invalidJSON)
	if len(steps.reasons) > 0 {
		keys := make([]string, 0, len(steps.reasons))
		for k := range steps.reasons {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return steps.reasons[keys[i]] > steps.reasons[keys[j]] })
		_, _ = fmt.Fprintln(out, "why answers were rejected (every attempt counted):")
		for _, k := range keys {
			_, _ = fmt.Fprintf(out, "  %3d  %s\n", steps.reasons[k], k)
		}
	}
	r := score(rows, got)
	r.withhold(out)
	r.print(out, lf.Status)

	// Where the checks sent each row, and accuracy on the published rows
	// alone: the answers no person would look at before they are used.
	counts, verified, rejected, onRecheck := map[cve.Status]int{}, 0, 0, 0
	var published []label
	for _, l := range rows {
		res := got[l.CVEID].res
		counts[res.Status]++
		if res.Status == cve.StatusPublished && len(res.FailedChecks) > 0 || strings.HasPrefix(res.ReviewReason, "the second extraction") {
			verified++
		}
		if res.Status == cve.StatusReview && slices.ContainsFunc(res.Match.NameChecks, triage.RejectedFirstYes) {
			rejected++
		}
		if slices.ContainsFunc(res.Match.Assets, func(a cve.AssetHit) bool { return a.LinkedBy == triage.LinkedOnRecheck }) {
			onRecheck++
		}
		if res.Status == cve.StatusPublished {
			published = append(published, l)
		}
	}
	_, _ = fmt.Fprintf(out, "\noutcomes: %d published, %d review (%d from a rejected first \"yes\"), %d other; %d CVEs with a package linked on recheck; %d went through the second extraction\n",
		counts[cve.StatusPublished], counts[cve.StatusReview], rejected, len(rows)-counts[cve.StatusPublished]-counts[cve.StatusReview], onRecheck, verified)
	printPublished(out, r, published, got)
	return nil
}

// printPublished prints accuracy on the published rows alone. It is held to
// the same bar as the headline (minScored): a smaller set gives a number
// that moves by more than 2 points per row and reads as a result.
func printPublished(out io.Writer, r report, published []label, got map[string]outcome) {
	pr := score(published, got)
	switch {
	case r.right == nil: // the headline was withheld and says why
	case pr.scored < minScored:
		_, _ = fmt.Fprintf(out, "published rows only (%d): fewer than %d, no accuracy printed\n", pr.scored, minScored)
	default:
		_, _ = fmt.Fprintf(out, "published rows only (%d):\n", pr.scored)
		for _, f := range fields {
			_, _ = fmt.Fprintf(out, "  %-22s %s\n", f, pct(pr.right[f], pr.scored))
		}
	}
}

// stepStats counts what the extraction step did, from the pipeline's hook.
// eval runs one CVE at a time, so no lock is needed.
type stepStats struct {
	first, firstInvalid, repairs, invalidJSON int
	reasons                                   map[string]int // rejected field -> count
}

func (s *stepStats) observe(c triage.Call) {
	firstAnswer := c.Step == "extract" || c.Step == "single"
	switch {
	case c.Outcome == triage.OutcomeCalled && firstAnswer && c.Err == nil:
		s.first++
	case c.Outcome == triage.OutcomeCalled && c.Step == "repair":
		s.repairs++
	case c.Outcome != triage.OutcomeCalled && firstAnswer:
		s.firstInvalid++
	}
	if c.Outcome == triage.OutcomeInvalidJSON {
		s.invalidJSON++
	}
	if s.reasons == nil {
		s.reasons = map[string]int{}
	}
	for _, p := range c.Problems {
		// "field: reason with a quoted value": group by field and the
		// reason up to the first quoted value.
		key, _, _ := strings.Cut(p, "\"")
		s.reasons[strings.TrimSpace(key)]++
		fmt.Fprintf(os.Stderr, "  rejected (%s): %s\n", c.Step, p)
	}
}

// deciderFor returns the hook for -decider. "rules" answers from the
// fallback rules alone. "systemone:<model>" asks a decision model on
// Ollama's /v1/systemone, which scores the four priorities and writes no
// text. That endpoint is Ollama's own, not part of the OpenAI-compatible
// API, so this variant exists here to be measured and is not wired into
// the worker.
// systemOneLevels are the four priorities from least to most urgent, in the
// words of the decide prompt's table.
var systemOneLevels = []string{
	"P4 no action needed: we do not run it, our version is not affected, or the effect is negligible",
	"P3 schedule: we run an affected version and cvss_score is 4 or more, or we run the product and cannot tell whether our version is affected",
	"P2 patch in the current cycle: we run an affected version and cvss_score is 8 or more",
	"P1 patch now: known_exploited is true and we run an affected version, or anyone on the network can run code or log in without an account on an affected version we run",
}

// deciderFor returns the function that stands in for the decide call.
// systemone:<model> asks an Ollama decision model to choose one of four
// labels; systemone-score:<model> asks it to place the CVE on the ordered
// scale and takes the most likely level.
func deciderFor(name, baseURL string) (func(context.Context, string, triage.Facts) (cve.Priority, error), error) {
	kind, model, _ := strings.Cut(name, ":")
	switch {
	case name == "model":
		return nil, nil
	case name == "rules":
		return func(_ context.Context, _ string, f triage.Facts) (cve.Priority, error) {
			return triage.FallbackPriority(f), nil
		}, nil
	case kind != "systemone" && kind != "systemone-score" || model == "":
		return nil, fmt.Errorf("-decider must be model, rules, systemone:<model> or systemone-score:<model>, got %q", name)
	}
	question := map[string]any{"type": "choice", "instructions": "How urgently must the organisation act on this vulnerability?",
		"criteria": map[string]string{"P4": systemOneLevels[0][3:], "P3": systemOneLevels[1][3:], "P2": systemOneLevels[2][3:], "P1": systemOneLevels[3][3:]}}
	if kind == "systemone-score" {
		question["type"], question["criteria"] = "score", systemOneLevels
	}
	url := strings.TrimRight(baseURL, "/") + "/systemone"
	return func(ctx context.Context, facts string, _ triage.Facts) (cve.Priority, error) {
		body, _ := json.Marshal(map[string]any{"model": model, "state": facts, "questions": map[string]any{"priority": question}})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }() // read only: a close error loses nothing
		var out struct {
			Answers map[string]struct {
				Choice        string             `json:"choice"`
				Probabilities map[string]float64 `json:"probabilities"`
			} `json:"answers"`
			Error string `json:"error"`
		}
		// The same cap as internal/llm's maxResponseBytes: an answer is a
		// few kilobytes, anything larger is a fault.
		const maxDeciderBody = 1 << 20
		if err := json.NewDecoder(io.LimitReader(resp.Body, maxDeciderBody)).Decode(&out); err != nil || resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("systemone: status %d %s", resp.StatusCode, out.Error)
		}
		a := out.Answers["priority"]
		if kind == "systemone-score" {
			best, top := "", -1.0
			for level, p := range a.Probabilities {
				if p > top {
					best, top = level, p
				}
			}
			// Level "0" is P4 and level "3" is P1.
			return cve.Priority(map[string]string{"0": "P4", "1": "P3", "2": "P2", "3": "P1"}[best]), nil
		}
		return cve.Priority(a.Choice), nil
	}, nil
}

func promptVersion(mode string) string {
	if mode == triage.ModeSingle {
		return triage.SinglePrompts
	}
	return triage.Prompts
}

// loadRecords reads a recorded NVD API response and projects every record
// the way the enrich_route pipeline does: product ranges, the known-exploited
// flag and one CVSS score (4.0 before 3.1 before 3.0, primary source first).
func loadRecords(path string) ([]cve.Record, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	type metric struct {
		Type     string `json:"type"`
		CVSSData struct {
			Version   string  `json:"version"`
			BaseScore float64 `json:"baseScore"`
		} `json:"cvssData"`
	}
	var file struct {
		Vulnerabilities []struct {
			CVE struct {
				ID             string  `json:"id"`
				VulnStatus     string  `json:"vulnStatus"`
				CisaExploitAdd *string `json:"cisaExploitAdd"`
				Descriptions   []struct {
					Lang, Value string
				} `json:"descriptions"`
				References []cve.Reference `json:"references"`
				Metrics    struct {
					V40 []metric `json:"cvssMetricV40"`
					V31 []metric `json:"cvssMetricV31"`
					V30 []metric `json:"cvssMetricV30"`
				} `json:"metrics"`
				Affected []struct {
					AffectedData []struct {
						Vendor, Product string
						Versions        []struct {
							Version, Status, LessThan, LessThanOrEqual string
						}
					} `json:"affectedData"`
				} `json:"affected"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(b, &file); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	var out []cve.Record
	for _, v := range file.Vulnerabilities {
		c := v.CVE
		rec := cve.Record{ID: c.ID, VulnStatus: c.VulnStatus, References: c.References}
		for _, d := range c.Descriptions {
			if d.Lang == "en" {
				rec.Description = d.Value
			}
		}
		for _, a := range c.Affected {
			for _, d := range a.AffectedData {
				aff := cve.Affected{Vendor: d.Vendor, Product: d.Product}
				for _, ver := range d.Versions {
					if ver.Status == "" || ver.Status == "affected" {
						aff.Ranges = append(aff.Ranges, cve.Range{From: ver.Version, ToExcl: ver.LessThan, ToIncl: ver.LessThanOrEqual})
					}
				}
				rec.Affected = append(rec.Affected, aff)
			}
		}
		rec.Signals.KEV = c.CisaExploitAdd != nil
		for _, list := range [][]metric{c.Metrics.V40, c.Metrics.V31, c.Metrics.V30} {
			sort.SliceStable(list, func(i, j int) bool { return list[i].Type == "Primary" && list[j].Type != "Primary" })
			if len(list) > 0 && rec.Signals.CVSSVersion == "" {
				rec.Signals.CVSSVersion, rec.Signals.CVSSScore = list[0].CVSSData.Version, list[0].CVSSData.BaseScore
			}
		}
		out = append(out, rec)
	}
	return out, nil
}
