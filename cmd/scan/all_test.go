package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cvetriage/internal/cve"
	"cvetriage/internal/graph"
	"cvetriage/internal/reach"
)

func TestLoadConfig(t *testing.T) {
	write := func(body string) string {
		p := filepath.Join(t.TempDir(), "repos.json")
		os.WriteFile(p, []byte(body), 0o600)
		return p
	}
	p := write(`{"sources": [
		{"name": "web", "git": "git@github.com:example/web.git", "ref": "release/1.x", "reach": true},
		{"name": "api", "path": "code/api", "owner": "team-a", "service": "api", "sboms": ["api.cdx.json"]},
		{"name": "lib", "git": "https://example.com/org/lib.git"}]}`)
	got, err := loadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Name != "api" || got[0].Path != filepath.Join(filepath.Dir(p), "code/api") ||
		got[0].SBOMs[0] != filepath.Join(filepath.Dir(p), "api.cdx.json") || got[2].Name != "web" || got[2].Reach == nil || got[1].Reach != nil {
		t.Errorf("sources: %+v", got)
	}

	const secret = "ghp_notARealTokenJustATestValue"
	for name, body := range map[string]string{
		"no sources":        `{"sources": []}`,
		"upper-case name":   `{"sources": [{"name": "Web", "path": "x"}]}`,
		"name is a flag":    `{"sources": [{"name": "-rf", "path": "x"}]}`,
		"listed twice":      `{"sources": [{"name": "a", "path": "x"}, {"name": "a", "path": "y"}]}`,
		"path and git":      `{"sources": [{"name": "a", "path": "x", "git": "https://example.com/a.git"}]}`,
		"neither":           `{"sources": [{"name": "a"}]}`,
		"ref on a path":     `{"sources": [{"name": "a", "path": "x", "ref": "main"}]}`,
		"ref is a flag":     `{"sources": [{"name": "a", "git": "https://example.com/a.git", "ref": "--upload-pack=x"}]}`,
		"plain http":        `{"sources": [{"name": "a", "git": "http://example.com/a.git"}]}`,
		"local file":        `{"sources": [{"name": "a", "git": "file:///etc"}]}`,
		"ext transport":     `{"sources": [{"name": "a", "git": "ext::sh -c id"}]}`,
		"token in the URL":  `{"sources": [{"name": "a", "git": "https://x-access-token:` + secret + `@github.com/o/r.git"}]}`,
		"user in https URL": `{"sources": [{"name": "a", "git": "https://` + secret + `@github.com/o/r.git"}]}`,
		"password over ssh": `{"sources": [{"name": "a", "git": "ssh://git:` + secret + `@github.com/o/r.git"}]}`,
		"misspelt field":    `{"sources": [{"name": "a", "path": "x", "reech": false}]}`,
	} {
		_, err := loadConfig(write(body))
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: the error repeats the credential: %v", name, err)
		}
	}
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
}

// A repository made on disk for the test; nothing is fetched from anywhere.
func TestCloneRunsNothingFromTheRepository(t *testing.T) {
	origin := t.TempDir()
	git(t, origin, "init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(origin, "go.mod"), []byte("module example.com/x\n"), 0o600)
	os.WriteFile(filepath.Join(origin, ".gitmodules"), []byte("[submodule \"sub\"]\n\tpath = sub\n\turl = https://example.invalid/sub.git\n"), 0o600)
	git(t, origin, "add", ".")
	git(t, origin, "commit", "-q", "-m", "one")

	cache := t.TempDir()
	src := Source{Name: "x", Git: origin, Ref: "main"}
	if _, _, err := clone(context.Background(), cache, src); err == nil {
		t.Fatal("a local path was cloned although only https and ssh are allowed")
	}
	defer func(old string) { gitProtocols = old }(gitProtocols)
	gitProtocols = "file"
	// A stale file from an earlier clone must not survive.
	os.MkdirAll(filepath.Join(cache, "x"), 0o700)
	os.WriteFile(filepath.Join(cache, "x", "old.txt"), nil, 0o600)

	dir, commit, err := clone(context.Background(), cache, src)
	if err != nil {
		t.Fatal(err)
	}
	if len(commit) != 40 {
		t.Errorf("commit %q", commit)
	}
	if _, err := os.Stat(filepath.Join(dir, "go.mod")); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "old.txt")); err == nil {
		t.Error("the clone kept a file from the run before")
	}
	if hooks, _ := os.ReadDir(filepath.Join(dir, ".git", "hooks")); len(hooks) != 0 {
		t.Errorf("hooks installed: %v", hooks)
	}
	if sub, _ := os.ReadDir(filepath.Join(dir, "sub")); len(sub) != 0 {
		t.Error("a submodule was fetched")
	}

	// The next run fetches into the kept copy instead of cloning again, and
	// leaves nothing of what the run before left.
	os.WriteFile(filepath.Join(origin, "go.mod"), []byte("module example.com/y\n"), 0o600)
	git(t, origin, "commit", "-q", "-am", "two")
	os.WriteFile(filepath.Join(dir, ".git", "kept"), nil, 0o600) // gone if cloned again
	os.WriteFile(filepath.Join(dir, "untracked.txt"), nil, 0o600)
	os.WriteFile(filepath.Join(dir, ".gitmodules"), []byte("edited"), 0o600)
	dir, second, err := clone(context.Background(), cache, src)
	if err != nil {
		t.Fatal(err)
	}
	if second == commit || len(second) != 40 {
		t.Errorf("second run at %q, first at %q", second, commit)
	}
	if _, err := os.Stat(filepath.Join(dir, ".git", "kept")); err != nil {
		t.Error("cloned again instead of fetching into the kept copy")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "go.mod")); string(b) != "module example.com/y\n" {
		t.Errorf("go.mod after the fetch: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, ".gitmodules")); string(b) == "edited" {
		t.Error("a changed file survived the checkout")
	}
	if _, err := os.Stat(filepath.Join(dir, "untracked.txt")); err == nil {
		t.Error("a file from the run before survived")
	}
	if hooks, _ := os.ReadDir(filepath.Join(dir, ".git", "hooks")); len(hooks) != 0 {
		t.Errorf("hooks installed: %v", hooks)
	}

	// A copy that cannot be fetched into is replaced by a fresh clone.
	os.WriteFile(filepath.Join(dir, ".git", "HEAD"), []byte("broken"), 0o600)
	if _, third, err := clone(context.Background(), cache, src); err != nil || third != second {
		t.Errorf("after a broken copy: %q %v", third, err)
	}
}

// stubGo stands in for the two go commands a scan runs: govulncheck and
// go mod graph.
func stubGo(t *testing.T) {
	real, realGraph := scanModule, goModGraph
	t.Cleanup(func() { scanModule, goModGraph = real, realGraph })
	goModGraph = func(context.Context, string) ([]byte, error) {
		return []byte("golang.org/x/text@v0.3.5 golang.org/x/tools@v0.0.0-20180917221912-90fa682c2a6e\n"), nil
	}
	scanModule = func(_ context.Context, dir string, _ []string) ([]reach.Finding, error) {
		f := reach.Finding{CVE: "CVE-2021-38561", Module: "golang.org/x/text", FixedVersion: "v0.3.7", FoundVersion: "v0.3.6", Reachable: cve.No}
		if filepath.Base(dir) == "payments" {
			f.FoundVersion, f.Reachable, f.Symbols = "v0.3.5", cve.Yes, []string{"language.Parse"}
		}
		return []reach.Finding{f}, nil
	}
}

func TestScanAllKeepsTheLastSnapshotOfAFailedSource(t *testing.T) {
	stubGo(t)
	sources, err := loadConfig("../../seed/repos.json")
	if err != nil {
		t.Fatal(err)
	}
	o := options{offline: true, now: time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)}
	first := scanAll(context.Background(), sources, nil, 2, o)
	if n := len(first.Sources); n != 3 || first.Sources[0].Name != "payments" || first.Sources[2].Name != "search" {
		t.Fatalf("sources: %+v", first.Sources)
	}
	for _, s := range first.Sources {
		if s.Stale || len(s.Assets) == 0 || s.VulnsChecked || !s.ReachScanned {
			t.Errorf("%s: %+v", s.Name, s)
		}
	}
	// The same input gives the same bytes, whatever the concurrency.
	a, _ := json.Marshal(first)
	b, _ := json.Marshal(scanAll(context.Background(), sources, nil, 1, o))
	if string(a) != string(b) {
		t.Error("two runs over the same sources differ")
	}

	// Next run: search cannot be scanned.
	defer func(real func(context.Context, Source, options) (graph.Snapshot, error)) { scanOne = real }(scanOne)
	scanOne = func(ctx context.Context, s Source, o options) (graph.Snapshot, error) {
		if s.Name == "search" {
			return graph.Snapshot{}, errors.New("git clone: exit status 128")
		}
		return scanSource(ctx, s, o)
	}
	previous := map[string]graph.Snapshot{}
	for _, s := range first.Sources {
		previous[s.Name] = s
	}
	later := o
	later.now = o.now.Add(time.Hour)
	second := scanAll(context.Background(), sources, previous, 3, later)
	search := second.Sources[2]
	if !search.Stale || search.Error != "git clone: exit status 128" || len(search.Assets) != len(first.Sources[2].Assets) || !search.ScannedAt.Equal(o.now) {
		t.Errorf("failed source: %+v", search)
	}
	for _, s := range second.Sources[:2] {
		if s.Stale || !s.ScannedAt.Equal(later.now) || len(s.Assets) == 0 {
			t.Errorf("%s was touched by another source's failure: stale %v at %v", s.Name, s.Stale, s.ScannedAt)
		}
	}
	// A source that fails on its first scan is listed, empty and stale.
	never := scanAll(context.Background(), sources, nil, 3, later).Sources[2]
	if !never.Stale || len(never.Assets) != 0 || never.Error == "" {
		t.Errorf("first scan failed: %+v", never)
	}
}

func TestAllWritesTheWorkersFilesFromTheGraph(t *testing.T) {
	stubGo(t)
	out := t.TempDir()
	// Left by an earlier run that did ask OSV.
	os.WriteFile(filepath.Join(out, "vulns.json"), []byte(`{"vulns": []}`), 0o600)
	if err := all([]string{"-config", "../../seed/repos.json", "-out", out, "-offline", "-merge", "../../seed/infrastructure.json"}); err != nil {
		t.Fatal(err)
	}
	var inv struct {
		Assets []struct{ Name, Repo, Package, Version string }
	}
	b, _ := os.ReadFile(filepath.Join(out, "inventory.json"))
	if err := json.Unmarshal(b, &inv); err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, a := range inv.Assets {
		found[a.Repo+" "+a.Package+" "+a.Version] = true
	}
	for _, want := range []string{"payments golang.org/x/text 0.3.5", "search golang.org/x/text 0.3.6", "reports jinja2 3.1.2"} {
		if !found[want] {
			t.Errorf("inventory lacks %q", want)
		}
	}
	if inv.Assets[0].Repo != "" {
		t.Errorf("the declared infrastructure does not come first: %+v", inv.Assets[0])
	}
	var report reach.Report
	b, _ = os.ReadFile(filepath.Join(out, "reach.json"))
	if err := json.Unmarshal(b, &report); err != nil || len(report.Findings) != 2 || report.Findings[0].Repo != "payments" || report.Findings[1].Repo != "search" {
		t.Errorf("reach.json: %s", b)
	}
	if _, err := os.Stat(filepath.Join(out, "vulns.json")); err == nil {
		t.Error("offline run wrote vulns.json; its absence is what says \"not checked\"")
	}
	if _, err := os.Stat(filepath.Join(out, "scan.json")); err != nil {
		t.Error(err)
	}
}
