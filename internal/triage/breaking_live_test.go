// A live check of the release-notes fetch path against github.com, unauthenticated. Skipped unless RELEASE_NOTES_LIVE=1.
// It sends at most 2 requests per row (the two tag forms), 10 in all; the model is a fake that answers "unclear".

package triage

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"strings"
	"testing"

	"cvetriage/internal/config"
	"cvetriage/internal/cve"
	"cvetriage/internal/fetch"
	"cvetriage/internal/osv"
)

func TestBreakingLiveReleasePages(t *testing.T) {
	if os.Getenv("RELEASE_NOTES_LIVE") != "1" {
		t.Skip("set RELEASE_NOTES_LIVE=1 to fetch real release pages from github.com")
	}
	b, err := os.ReadFile("../../eval/breaking_rows.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Rows []struct{ Ecosystem, Package, From, To, Repository, Notes string }
	}
	if err := json.Unmarshal(b, &file); err != nil {
		t.Fatal(err)
	}
	// The worker's own fetch settings, from its defaults.
	cfg, err := config.LoadWorker(func(k string) string { return map[string]string{"DATABASE_URL": "postgres://unused"}[k] })
	if err != nil {
		t.Fatal(err)
	}
	f := fetch.New(cfg.Fetch, slog.Default())
	for _, c := range []struct {
		pkg, to string
		read    bool // a release page is expected
	}{
		{"jinja2", "", true},
		{"github.com/sirupsen/logrus", "", true},
		{"flask", "", true}, // a major bump: asked since the model may lower it to likely
		{"lodash", "", false},
		{"jinja2", "9.9.9", false}, // no such tag: a 404
	} {
		for _, row := range file.Rows {
			if row.Package != c.pkg {
				continue
			}
			to := row.To
			if c.to != "" {
				to = c.to
			}
			llm := &fakeLLM{answers: map[string][]string{"breaking": {`{"breaking":"unclear","quotes":[],"must_change":""}`}}}
			p := New(Deps{LLM: llm, Fetcher: f, Vulns: osv.NewIndex([]osv.Vuln{{Repo: "eval", Source: "eval", Package: row.Package, CVEs: []string{"CVE-0000-0000"}, Repository: row.Repository}})},
				Options{ReleaseNotes: true})
			got, _ := p.Breaking(context.Background(), "CVE-0000-0000", cve.AssetHit{Package: row.Package, Ecosystem: row.Ecosystem, Version: row.From, Repo: "eval", Source: "eval"}, to)
			t.Logf("%s %s to %s: %s, %v", row.Package, row.From, to, got.Breaking, got.BreakingReasons)
			if (llm.calls["breaking"] == 1) != c.read {
				t.Errorf("%s %s: model asked %d times, want a page read: %v", row.Package, to, llm.calls["breaking"], c.read)
				continue
			}
			// The page's text must hold the notes themselves, not only GitHub's page furniture.
			if c.read {
				head := normalizeText(row.Notes)[:60]
				if !strings.Contains(normalizeText(llm.users[0]), head) {
					t.Errorf("%s %s: the notes (%q...) are not in what the model was given:\n%s", row.Package, to, head, llm.users[0])
				}
			}
		}
	}
}
