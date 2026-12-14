package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"cvetriage/internal/cve"
	"cvetriage/internal/graph"
	"cvetriage/internal/match"
	"cvetriage/internal/osv"
	"cvetriage/internal/reach"
)

func TestLoadConfig(t *testing.T) {
	write := func(body string) string {
		p := filepath.Join(t.TempDir(), "repos.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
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
	if err := os.WriteFile(filepath.Join(origin, "go.mod"), []byte("module example.com/x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(origin, ".gitmodules"), []byte("[submodule \"sub\"]\n\tpath = sub\n\turl = https://example.invalid/sub.git\n"), 0o600); err != nil {
		t.Fatal(err)
	}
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
	if err := os.MkdirAll(filepath.Join(cache, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "x", "old.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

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
	if err := os.WriteFile(filepath.Join(origin, "go.mod"), []byte("module example.com/y\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git(t, origin, "commit", "-q", "-am", "two")
	if err := os.WriteFile(filepath.Join(dir, ".git", "kept"), nil, 0o600); err != nil { // gone if cloned again
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "untracked.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".gitmodules"), []byte("edited"), 0o600); err != nil {
		t.Fatal(err)
	}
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
	if err := os.WriteFile(filepath.Join(dir, ".git", "HEAD"), []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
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
	if err := os.WriteFile(filepath.Join(out, "vulns.json"), []byte(`{"vulns": []}`), 0o600); err != nil {
		t.Fatal(err)
	}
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

// -only scans the sources it names; the others keep their last snapshot
// unchanged, so a one-source rescan does not drop the rest from the graph.
// A source no longer in the config is not carried.
func TestOnlyCarriesTheOtherSourcesForward(t *testing.T) {
	stubGo(t)
	sources, err := loadConfig("../../seed/repos.json")
	if err != nil {
		t.Fatal(err)
	}
	o := options{offline: true, now: time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)}
	first := scanAll(context.Background(), sources, nil, 2, o)
	previous := map[string]graph.Snapshot{"gone": {Name: "gone"}}
	for _, s := range first.Sources {
		previous[s.Name] = s
	}
	later := o
	later.now, later.only = o.now.Add(time.Hour), map[string]bool{"search": true}
	second := scanAll(context.Background(), sources, previous, 2, later)
	if len(second.Sources) != 3 {
		t.Fatalf("sources: %+v", second.Sources)
	}
	for i, s := range second.Sources {
		switch {
		case s.Name == "search" && !s.ScannedAt.Equal(later.now):
			t.Errorf("search was not rescanned: %v", s.ScannedAt)
		case s.Name != "search" && !reflect.DeepEqual(s, first.Sources[i]):
			t.Errorf("%s was not carried forward unchanged: %+v", s.Name, s)
		}
	}
	// Left out with no snapshot to carry: listed, empty and stale.
	if never := scanAll(context.Background(), sources, nil, 2, later).Sources[0]; !never.Stale || len(never.Assets) != 0 || never.Error == "" {
		t.Errorf("never scanned: %+v", never)
	}
	if err := all([]string{"-config", "../../seed/repos.json", "-out", t.TempDir(), "-offline", "-only", "search,nope"}); err == nil || !strings.Contains(err.Error(), `"nope"`) {
		t.Errorf("an unknown -only name: %v", err)
	}
}

// go mod graph needs the network, so -offline skips it.
func TestOfflineSkipsGoModGraph(t *testing.T) {
	stubGo(t)
	calls, stub := 0, goModGraph
	goModGraph = func(ctx context.Context, dir string) ([]byte, error) { calls++; return stub(ctx, dir) }
	sources, err := loadConfig("../../seed/repos.json")
	if err != nil {
		t.Fatal(err)
	}
	payments := sources[0]
	// OSV is answered by a stand-in.
	online := options{osv: osv.Client{HTTP: &http.Client{Transport: noAdvisories{}}}}
	if _, err := scanSource(context.Background(), payments, online); err != nil || calls == 0 {
		t.Fatalf("online: %d go mod graph runs, %v", calls, err)
	}
	calls = 0
	if _, err := scanSource(context.Background(), payments, options{offline: true}); err != nil || calls != 0 {
		t.Errorf("offline: %d go mod graph runs, %v", calls, err)
	}
}

// A carried snapshot, left out by -only or kept after a failed scan, takes
// its owner and service from the config, not from the run that made it.
func TestCarriedSnapshotsTakeOwnerAndServiceFromTheConfig(t *testing.T) {
	stubGo(t)
	sources, err := loadConfig("../../seed/repos.json")
	if err != nil {
		t.Fatal(err)
	}
	o := options{offline: true, now: time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)}
	previous := map[string]graph.Snapshot{}
	for _, s := range scanAll(context.Background(), sources, nil, 2, o).Sources {
		s.Owner, s.Service = "old-team", "old-service"
		previous[s.Name] = s
	}
	defer func(real func(context.Context, Source, options) (graph.Snapshot, error)) { scanOne = real }(scanOne)
	scanOne = func(context.Context, Source, options) (graph.Snapshot, error) {
		return graph.Snapshot{}, errors.New("git clone: exit status 128")
	}
	// payments is left out; search is scanned and fails.
	o.only = map[string]bool{"search": true}
	for _, s := range scanAll(context.Background(), sources, previous, 2, o).Sources {
		var want Source
		for _, c := range sources {
			if c.Name == s.Name {
				want = c
			}
		}
		if s.Owner != want.Owner || s.Service != want.Service {
			t.Errorf("%s: owner %q service %q, config says %q %q", s.Name, s.Owner, s.Service, want.Owner, want.Service)
		}
	}
}

// Each file is replaced whole, never rewritten in place: a run killed
// mid-write must not leave a truncated scan.json that every later run
// fails to read, and a reader that opened a file before the write keeps
// reading a whole file.
func TestAllReplacesItsFilesWhole(t *testing.T) {
	stubGo(t)
	out := t.TempDir()
	open := map[string]*os.File{}
	for _, name := range []string{"scan.json", "reach.json", "inventory.json"} {
		if err := os.WriteFile(filepath.Join(out, name), []byte("{}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }() // read only: a close error loses nothing
		open[name] = f
	}
	if err := all([]string{"-config", "../../seed/repos.json", "-out", out, "-offline"}); err != nil {
		t.Fatal(err)
	}
	for name, f := range open {
		if b, _ := io.ReadAll(f); string(b) != "{}\n" {
			t.Errorf("%s was rewritten in place: an earlier reader now sees %d bytes of the new file", name, len(b))
		}
		if fi, err := os.Stat(filepath.Join(out, name)); err != nil || fi.Mode().Perm() != 0o644 {
			t.Errorf("%s: %v %v", name, fi, err)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(out, "*.tmp")); len(left) > 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
}

// A go.mod listing a module on the -osv-skip list is not given to go mod
// graph, which would ask the module proxy for it by name; another go.mod of
// the same repository still is.
func TestSkipListHoldsGoModGraph(t *testing.T) {
	stubGo(t)
	var graphed []string
	goModGraph = func(_ context.Context, dir string) ([]byte, error) {
		b, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		graphed = append(graphed, strings.SplitN(string(b), "\n", 2)[0])
		return nil, err
	}
	root := t.TempDir()
	for name, req := range map[string]string{"billing": "git.corp.example/ledger v1.2.0", "web": "golang.org/x/text v0.3.5"} {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/"+name+"\n\ngo 1.22\n\nrequire "+req+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	o := options{osv: osv.Client{HTTP: &http.Client{Transport: noAdvisories{}}}, skip: osv.Skip{regexp.MustCompile(`^git\.corp\.example/.*$`)}}
	if _, err := scanSource(context.Background(), Source{Name: "r", Path: root}, o); err != nil {
		t.Fatal(err)
	}
	if want := []string{"module example.com/web"}; !reflect.DeepEqual(graphed, want) {
		t.Errorf("go mod graph ran for %q, want %q", graphed, want)
	}
}

// noAdvisories answers an OSV batch of one query with no advisories.
type noAdvisories struct{}

func (noAdvisories) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"results":[{}]}`)), Header: http.Header{}}, nil
}

// A govulncheck finding on the standard library gets a Go toolchain asset in
// the inventory `scan all` writes, so the worker ties it to that go.mod. The
// seed go.mod has only a go line, so the asset is that floor, and the host's
// Go above it pins it.
func TestAllGivesStdlibFindingsAnAsset(t *testing.T) {
	stubGo(t)
	scanModule = func(context.Context, string, []string) ([]reach.Finding, error) {
		return []reach.Finding{{CVE: "CVE-2024-24790", Module: "stdlib", Package: "net/netip", FoundVersion: "v1.27.2", FixedVersion: "v1.27.3", Reachable: cve.Yes}}, nil
	}
	out := t.TempDir()
	if err := all([]string{"-config", "../../seed/repos.json", "-out", out, "-offline", "-only", "payments"}); err != nil {
		t.Fatal(err)
	}
	inv, err := match.Load(filepath.Join(out, "inventory.json"))
	if err != nil {
		t.Fatal(err)
	}
	got := inv.ByPackage("payments", "stdlib")
	if len(got) != 1 || got[0].Version != "1.27" || !got[0].VersionFloor || got[0].Vendor != "golang" || got[0].Product != "go" {
		t.Fatalf("stdlib assets = %+v, want one golang/go 1.27, a floor", got)
	}
	scans, err := reach.Load(filepath.Join(out, "reach.json"))
	if err != nil {
		t.Fatal(err)
	}
	if ids := scans.Unpinned(inv); len(ids) != 0 {
		t.Errorf("unpinned findings = %v, want none", ids)
	}
}

// The stdlib asset takes go.mod's toolchain line as the Go it builds with,
// and its go line only as a floor.
func TestStdlibAssetVersionFromGoMod(t *testing.T) {
	for _, tc := range []struct {
		gomod, want string
		floor       bool
	}{
		{"module m\n\ngo 1.27\n\ntoolchain go1.27.5\n", "1.27.5", false},
		{"module m\n\ngo 1.27.1\n", "1.27.1", true},
		{"module m\n\ngo 1.27.1\ntoolchain default\n", "1.27.1", true},
	} {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "svc"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "svc", "go.mod"), []byte(tc.gomod), 0o644); err != nil {
			t.Fatal(err)
		}
		got := stdlibAssets(dir, "r", []reach.Finding{{Module: "stdlib", FoundVersion: "v1.27.9", Source: "svc/go.mod"}})
		if len(got) != 1 || got[0].Version != tc.want || got[0].VersionFloor != tc.floor || got[0].Name != "r/svc/go.mod:stdlib@"+tc.want {
			t.Errorf("%q: assets %+v, want version %s, floor %v", tc.gomod, got, tc.want, tc.floor)
		}
	}
}
