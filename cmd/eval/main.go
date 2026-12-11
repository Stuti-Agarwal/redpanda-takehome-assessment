// Offline model benchmark: `eval bench` runs the real pipeline (route, extract, repair, decide) over CVEs from seed/nvd_sample.json.
// It prints, per model: valid-JSON rate, validation pass rate (enums and evidence quotes), repair attempts, and mean and p95 seconds per call.
// Advisory pages are not fetched, so runs are repeatable; the labelled evaluation is `eval score`, in score.go.

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"cvetriage/internal/config"
	"cvetriage/internal/cve"
	"cvetriage/internal/llm"
	"cvetriage/internal/match"
	"cvetriage/internal/triage"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "eval:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == "score" {
		return runScore(ctx, args[1:], out)
	}
	if len(args) > 0 && args[0] == "breaking" {
		return runBreaking(ctx, args[1:], out)
	}
	if len(args) > 0 && args[0] == "pairs" {
		return runPairs(ctx, args[1:], out)
	}
	if len(args) == 0 || args[0] != "bench" {
		return fmt.Errorf("usage: eval bench -models a,b [-base-url URL] [-n 8] | eval score -model a [-labels eval/labels.json] | eval pairs -model a [-pairs eval/name_pairs.json] | eval breaking [-model a] [-rows eval/breaking_rows.json]")
	}
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	models := fs.String("models", "", "comma-separated model names (required)")
	baseURL := fs.String("base-url", "http://localhost:11434/v1", "OpenAI-compatible endpoint")
	apiKey := fs.String("api-key", os.Getenv("LLM_API_KEY"), "API key, if the endpoint needs one")
	sample := fs.String("sample", "seed/nvd_sample.json", "recorded NVD response to take CVEs from")
	inventory := fs.String("inventory", "seed/inventory.json", "software inventory")
	n := fs.Int("n", 8, "number of CVEs")
	effort := fs.String("reasoning-effort", "", `sent as reasoning_effort when set; "none" turns thinking off`)
	timeout := fs.Duration("timeout", 5*time.Minute, "per-call timeout")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *models == "" {
		return fmt.Errorf("-models is required")
	}
	inv, err := match.Load(*inventory)
	if err != nil {
		return err
	}
	records, err := loadSample(*sample, *n)
	if err != nil {
		return err
	}

	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "model\tcves\tcalls\terrors\tvalid JSON\tpassed validation\trepairs\tmean s\tp95 s\tstatuses")
	for _, name := range strings.Split(*models, ",") {
		if name = strings.TrimSpace(name); name == "" {
			continue
		}
		client := llm.New(config.LLM{BaseURL: *baseURL, Model: name, APIKey: *apiKey,
			Timeout: *timeout, MaxTokens: 1024, ReasoningEffort: *effort}, nil)
		// One untimed call first, so loading the model into memory is not
		// counted as the latency of the first CVE.
		if _, err := client.Complete(ctx, "Answer with one word.", "Say ok.", nil); err != nil {
			fmt.Fprintf(tw, "%s\t-\t-\twarm-up failed: %v\n", name, err)
			continue
		}
		s := bench(ctx, client, inv, records)
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%s\t%s\t%d\t%.1f\t%.1f\t%s\n", name, len(records), s.calls, s.errors,
			pct(s.calls-s.errors-s.invalidJSON, s.calls-s.errors),
			pct(s.calls-s.errors-s.invalidJSON-s.invalidFields, s.calls-s.errors),
			s.repairs, s.mean(), s.p95(), s.statusSummary())
		tw.Flush()
	}
	return tw.Flush()
}

// stats collects what the pipeline reports through its Observe hook.
type stats struct {
	mu                                                 sync.Mutex
	calls, errors, invalidJSON, invalidFields, repairs int
	seconds                                            []float64
	statuses                                           map[string]int
}

func bench(ctx context.Context, client *llm.Client, inv *match.Inventory, records []cve.Record) *stats {
	s := &stats{statuses: map[string]int{}}
	p := triage.New(triage.Deps{LLM: client, Fetcher: noFetch{}, KEV: never{}, Seen: never{}, Inventory: inv},
		triage.Options{
			Weights:    triage.Weights{Quotes: 0.4, Model: 0.2, Agreement: 0.2, Source: 0.2},
			Thresholds: triage.Thresholds{Publish: 0.8, Review: 0.5},
			MaxRepairs: 2,
			Model:      client.Model(),
			Observe: func(c triage.Call) {
				s.mu.Lock()
				defer s.mu.Unlock()
				switch {
				case c.Outcome == triage.OutcomeInvalidJSON:
					s.invalidJSON++
				case c.Outcome == triage.OutcomeInvalidFields:
					s.invalidFields++
				case c.Err != nil:
					s.calls++
					s.errors++
				default:
					s.calls++
					s.seconds = append(s.seconds, c.Duration.Seconds())
					if c.Step == "repair" {
						s.repairs++
					}
				}
			},
		})
	for _, rec := range records {
		res, _, err := p.Run(ctx, rec)
		status := string(res.Status)
		if err != nil {
			status = "error"
		}
		s.statuses[status]++
	}
	return s
}

func (s *stats) mean() float64 {
	if len(s.seconds) == 0 {
		return 0
	}
	sum := 0.0
	for _, v := range s.seconds {
		sum += v
	}
	return sum / float64(len(s.seconds))
}

func (s *stats) p95() float64 {
	if len(s.seconds) == 0 {
		return 0
	}
	sorted := append([]float64(nil), s.seconds...)
	sort.Float64s(sorted)
	return sorted[(len(sorted)*95-1)/100]
}

func (s *stats) statusSummary() string {
	keys := make([]string, 0, len(s.statuses))
	for k := range s.statuses {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=%d", k, s.statuses[k])
	}
	return strings.Join(parts, " ")
}

func pct(part, whole int) string {
	if whole == 0 {
		return "-"
	}
	return fmt.Sprintf("%d%% (%d/%d)", part*100/whole, part, whole)
}

// noFetch and never stand in for the network and the database, so a
// benchmark measures the model and nothing else.
type noFetch struct{}

func (noFetch) Advisories(context.Context, []cve.Reference, string) []cve.Document { return nil }

type never struct{}

func (never) Listed(context.Context, string) (bool, error)                  { return false, nil }
func (never) Prior(context.Context, string) (string, string, string, error) { return "", "", "", nil }

// loadSample reads a recorded NVD API response and projects its first n
// records that name a product, the same way the enrich_route pipeline does.
func loadSample(path string, n int) ([]cve.Record, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var file struct {
		Vulnerabilities []struct {
			CVE struct {
				ID           string `json:"id"`
				Descriptions []struct {
					Lang, Value string
				} `json:"descriptions"`
				References []cve.Reference `json:"references"`
				Affected   []struct {
					AffectedData []struct {
						Vendor, Product string
					} `json:"affectedData"`
				} `json:"affected"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(b, &file); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	var out []cve.Record
	seen := map[string]bool{} // one CVE per product, for variety
	for _, v := range file.Vulnerabilities {
		rec := cve.Record{ID: v.CVE.ID, References: v.CVE.References}
		for _, d := range v.CVE.Descriptions {
			if d.Lang == "en" {
				rec.Description = d.Value
			}
		}
		for _, a := range v.CVE.Affected {
			for _, d := range a.AffectedData {
				rec.Affected = append(rec.Affected, cve.Affected{Vendor: d.Vendor, Product: d.Product})
			}
		}
		if len(rec.Affected) == 0 || seen[rec.Affected[0].Product] || rec.Validate() != nil {
			continue
		}
		seen[rec.Affected[0].Product] = true
		if out = append(out, rec); len(out) == n {
			break
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s holds no usable CVEs", path)
	}
	return out, nil
}
