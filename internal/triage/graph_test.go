package triage

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"cvetriage/internal/cve"
	"cvetriage/internal/graph"
	"cvetriage/internal/match"
	"cvetriage/internal/reach"
)

type fakeGraph struct {
	holders []graph.Affected
	err     error
}

func (g fakeGraph) BlastRadius(context.Context, string) ([]graph.Affected, error) {
	return g.holders, g.err
}

// The same module in two repositories at two versions.
var (
	inPayments = match.Asset{Name: "payments/go.mod:acme.example/server@5.3.9", Vendor: "Acme", Product: "Acme Server", Version: "5.3.9", Ecosystem: "go",
		Package: "acme.example/server", Source: "go.mod", Repo: "payments"}
	holders = []graph.Affected{
		{Repo: "billing", Owner: "team-bill", Services: []string{"invoices"}, Asset: scanned.Name, Package: "acme.example/server", Version: "5.3.10",
			LinkedBy: "govulncheck", Fixed: "5.3.50", Path: []string{"vuln:" + acme.ID, "pkg:go/acme.example/server@5.3.10", "manifest:billing/go.mod", "repo:billing"}},
		{Repo: "payments", Asset: inPayments.Name, Package: "acme.example/server", Version: "5.3.9", LinkedBy: "govulncheck", Fixed: "5.3.50",
			Path: []string{"vuln:" + acme.ID, "pkg:go/acme.example/server@5.3.9", "manifest:payments/go.mod", "repo:payments"}},
	}
)

func twoRepos(billing, payments cve.Tri) *reach.Index {
	return reach.NewIndex([]reach.Finding{
		{CVE: acme.ID, Module: "acme.example/server", FoundVersion: "v5.3.10", FixedVersion: "v5.3.50", Reachable: billing, Repo: "billing", Source: "go.mod"},
		{CVE: acme.ID, Module: "acme.example/server", FoundVersion: "v5.3.9", FixedVersion: "v5.3.50", Reachable: payments, Symbols: []string{"Exec"}, Repo: "payments", Source: "go.mod"},
	})
}

// One repository does not call the vulnerable code and another does: the
// result lists both. Only when none calls it does the result go to review,
// at the same priority, naming the scanned repositories.
func TestWorstCaseAcrossRepositories(t *testing.T) {
	stale := append([]graph.Affected(nil), holders...)
	stale[0].Stale = true
	for name, c := range map[string]struct {
		billing, payments cve.Tri
		holders           []graph.Affected
		remark            string // the review remark; empty means no review
	}{
		"one calls it":          {cve.No, cve.Yes, holders, ""},
		"none calls it":         {cve.No, cve.No, holders, "a scan of billing, payments found no call path to the vulnerable code; the priority"},
		"none, one scan stale":  {cve.No, cve.No, stale, "a scan of billing, payments found no call path to the vulnerable code from a stale scan; "},
		"one could not be told": {cve.No, cve.Unknown, holders, ""},
	} {
		res := run(t, setup{llm: goodLLM(0.9, "P2"), docs: advisory, reach: twoRepos(c.billing, c.payments), assets: []match.Asset{scanned, inPayments},
			graph: fakeGraph{holders: c.holders}}, acme)
		if res.Decision.Priority != cve.P2 {
			t.Errorf("%s: priority %s, want P2", name, res.Decision.Priority)
		}
		if got := res.Status == cve.StatusReview && strings.Contains(res.ReviewReason, c.remark); got != (c.remark != "") {
			t.Errorf("%s: status %s, review reason %q", name, res.Status, res.ReviewReason)
		}
		br := res.Match.BlastRadius
		if len(br) != 2 || br[0].Repo != "billing" || br[0].Reachable != c.billing || br[0].Version != "5.3.10" || br[0].Services[0] != "invoices" ||
			br[1].Repo != "payments" || br[1].Reachable != c.payments || br[1].Version != "5.3.9" || len(br[1].Path) != 4 {
			t.Errorf("%s: blast radius %+v", name, br)
		}
		if r := res.Decision.Rationale; !strings.Contains(r, "Held in 2 place(s): billing (acme.example/server 5.3.10, no call path found") || !strings.Contains(r, "; payments (acme.example/server 5.3.9, ") {
			t.Errorf("%s: the rationale does not name both repositories: %q", name, res.Decision.Rationale)
		}
		if c.payments == cve.Yes && (res.Match.ReachRepo != "payments" || len(res.Match.ReachSymbols) != 1) {
			t.Errorf("%s: the calling repository is not the one named: %q %v", name, res.Match.ReachRepo, res.Match.ReachSymbols)
		}
		// Each asset's own versions are in the fix list.
		if r := res.Remediation; r == nil || len(r.Assets) != 2 || r.Assets[0].From != "5.3.10" || r.Assets[1].From != "5.3.9" {
			t.Errorf("%s: remediation %+v", name, r)
		}
	}
}

func TestRetriageWhenTheAffectedSetChanges(t *testing.T) {
	base := setup{llm: goodLLM(0.9, "P1"), reach: twoRepos(cve.No, cve.Yes), assets: []match.Asset{scanned, inPayments}}
	with := func(h []graph.Affected) setup {
		s := base
		s.graph = fakeGraph{holders: h}
		return s
	}
	first := run(t, with(holders), acme)
	skipped := func(s setup) bool {
		t.Helper()
		s.seen = fakeSeen{hash: first.InputHash, prompt: Prompts, model: first.Model, priority: "P1"}
		_, skip, err := s.pipeline(t).Run(context.Background(), acme)
		if err != nil {
			t.Fatal(err)
		}
		return skip
	}
	rescanned := append([]graph.Affected(nil), holders...)
	rescanned[0].ScannedAt = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	if !skipped(with(holders)) || !skipped(with(rescanned)) {
		t.Error("the same affected set was triaged again")
	}
	third := append(append([]graph.Affected(nil), holders...), graph.Affected{Repo: "search", Asset: "search/go.mod:acme.example/server@5.3.10"})
	stale := append([]graph.Affected(nil), holders...)
	stale[1].Stale = true
	newService := append([]graph.Affected(nil), holders...)
	newService[1].Services = []string{"checkout"}
	for name, h := range map[string][]graph.Affected{"a third repository": third, "one fewer": holders[:1], "a scan went stale": stale,
		"a service now runs it": newService, "the graph is gone": nil} {
		if skipped(with(h)) {
			t.Errorf("%s: the stored result was kept", name)
		}
	}
	// A second repository's verdict alone (no graph loaded) also counts.
	s := base
	one := run(t, s, acme)
	s.reach = twoRepos(cve.No, cve.No)
	s.seen = fakeSeen{hash: one.InputHash, prompt: Prompts, model: one.Model}
	if _, skip, _ := s.pipeline(t).Run(context.Background(), acme); skip {
		t.Error("a changed verdict in the second repository did not cause a re-triage")
	}
}

// The graph is read before the model is asked anything; a database error
// is an error for the record (it is retried), never an empty blast radius.
func TestGraphErrorFailsTheRecord(t *testing.T) {
	s := setup{llm: goodLLM(0.9, "P1"), graph: fakeGraph{err: errors.New("connection refused")}}
	if _, _, err := s.pipeline(t).Run(context.Background(), acme); err == nil || len(s.llm.calls) != 0 {
		t.Errorf("err %v, model calls %v", err, s.llm.calls)
	}
}

func TestBlastRadiusKeepsAHolderTheMatchDoesNotList(t *testing.T) {
	got := blastRadius(holders, []cve.AssetHit{{Name: scanned.Name, Reachable: cve.No}})
	if len(got) != 2 || got[0].Reachable != cve.No || got[1].Reachable != cve.Unknown {
		t.Errorf("%+v", got)
	}
	if holdersNote(nil) != "" || holdersHash(nil) != "" {
		t.Error("no graph must leave the rationale and the hash as they were")
	}
}
