// The diff changes exactly one line; a breaking bump produces no proposal.
// A package that is absent from the manifest produces no proposal.
// With no token set, no HTTP request is made.

package fix

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"cvetriage/internal/cve"
)

const (
	goMod    = "module example.com/app\n\ngo 1.27\n\nrequire (\n\tgithub.com/acme/lib v1.4.2\n\tgithub.com/other/dep v0.3.1 // indirect\n)\n"
	goModInc = "module example.com/app\n\ngo 1.27\n\nrequire github.com/docker/docker v20.10.7+incompatible\n"
	npm      = "{\n  \"name\": \"web-app\",\n  \"version\": \"1.4.2\",\n  \"dependencies\": {\n    \"css-what\": \"6.1.0\",\n    \"lodash\": \"^4.17.20\",\n    \"tiny\": \"~0.2.3\",\n    \"zero\": \"^0.2.3\"\n  }\n}\n"
	pip      = "# pinned\nDjango==4.2.1\nrequests>=2.31.0\ntyping_extensions==4.9.0 ; python_version < \"3.12\"\n"
)

func TestProposeChangesExactlyOneLine(t *testing.T) {
	for name, c := range map[string]struct {
		manifest, kind, pkg, from, to string
		minus, plus                   string
	}{
		"go.mod":             {goMod, "go.mod", "github.com/acme/lib", "1.4.2", "1.4.9", "-\tgithub.com/acme/lib v1.4.2", "+\tgithub.com/acme/lib v1.4.9"},
		"go.mod, v prefixes": {goMod, "go.mod", "github.com/other/dep", "v0.3.1", "v0.3.2", "-\tgithub.com/other/dep v0.3.1 // indirect", "+\tgithub.com/other/dep v0.3.2 // indirect"},
		// The inventory drops "+incompatible" from the version and OSV keeps it on the fix; the line keeps its own suffix.
		"go.mod +incompatible":           {goModInc, "go.mod", "github.com/docker/docker", "20.10.7", "20.10.11+incompatible", "-require github.com/docker/docker v20.10.7+incompatible", "+require github.com/docker/docker v20.10.11+incompatible"},
		"go.mod +incompatible, bare fix": {goModInc, "go.mod", "github.com/docker/docker", "20.10.7", "20.10.11", "-require github.com/docker/docker v20.10.7+incompatible", "+require github.com/docker/docker v20.10.11+incompatible"},
		"package.json pin":               {npm, "package.json", "css-what", "6.1.0", "6.2.2", `-    "css-what": "6.1.0",`, `+    "css-what": "6.2.2",`},
		"tilde keeps prefix":             {npm, "package.json", "tiny", "0.2.3", "0.3.0", `-    "tiny": "~0.2.3",`, `+    "tiny": "~0.3.0",`},
		"caret on 0.x":                   {npm, "package.json", "zero", "0.2.3", "0.3.0", `-    "zero": "^0.2.3"`, `+    "zero": "^0.3.0"`},
		"requirements pin":               {pip, "requirements.txt", "django", "4.2.1", "4.2.17", "-Django==4.2.1", "+Django==4.2.17"},
		"pep 503 name":                   {pip, "requirements.txt", "typing-extensions", "4.9.0", "4.12.2", `-typing_extensions==4.9.0 ; python_version < "3.12"`, `+typing_extensions==4.12.2 ; python_version < "3.12"`},
	} {
		diff, ok := Propose([]byte(c.manifest), c.kind, c.pkg, c.from, c.to)
		if !ok {
			t.Errorf("%s: no proposal", name)
			continue
		}
		var minus, plus []string
		for _, line := range strings.Split(diff, "\n")[2:] { // skip the two file headers
			switch {
			case strings.HasPrefix(line, "-"):
				minus = append(minus, line)
			case strings.HasPrefix(line, "+"):
				plus = append(plus, line)
			}
		}
		if len(minus) != 1 || len(plus) != 1 || minus[0] != c.minus || plus[0] != c.plus {
			t.Errorf("%s: diff removes %q and adds %q\n%s", name, minus, plus, diff)
		}
		if !strings.HasPrefix(diff, "--- a/"+c.kind+"\n+++ b/"+c.kind+"\n@@ -") {
			t.Errorf("%s: not a unified diff:\n%s", name, diff)
		}
		// The whole file differs from the original in that one line only.
		p, _ := propose([]byte(c.manifest), c.kind, c.pkg, c.from, c.to)
		before, after := strings.Split(c.manifest, "\n"), strings.Split(string(p.After), "\n")
		changed := 0
		for i := range before {
			if len(after) != len(before) || before[i] != after[i] {
				changed++
			}
		}
		if changed != 1 {
			t.Errorf("%s: %d lines of the manifest changed, want 1", name, changed)
		}
	}
}

func TestNoProposal(t *testing.T) {
	twice := strings.Replace(npm, `"dependencies": {`, "\"devDependencies\": {\n    \"css-what\": \"6.1.0\"\n  },\n  \"dependencies\": {", 1)
	for name, c := range map[string]struct{ manifest, kind, pkg, from, to string }{
		"breaking bump":                    {npm, "package.json", "css-what", "6.1.0", "7.0.0"},
		"package absent":                   {npm, "package.json", "left-pad", "1.0.0", "1.0.1"},
		"line holds another version":       {npm, "package.json", "css-what", "6.0.0", "6.2.2"},
		"not an upgrade":                   {npm, "package.json", "css-what", "6.1.0", "6.1.0"},
		"downgrade":                        {npm, "package.json", "css-what", "6.1.0", "6.0.9"},
		"caret already admits the fix":     {npm, "package.json", "lodash", "4.17.20", "4.17.21"},
		"tilde already admits the fix":     {npm, "package.json", "tiny", "0.2.3", "0.2.9"},
		"0.x caret admits the same minor":  {npm, "package.json", "zero", "0.2.3", "0.2.9"},
		"range is never rewritten":         {pip, "requirements.txt", "requests", "2.31.0", "2.32.3"},
		"version that cannot be ordered":   {npm, "package.json", "css-what", "6.1.0", "latest"},
		"listed twice":                     {twice, "package.json", "css-what", "6.1.0", "6.2.2"},
		"pinned twice":                     {pip + "django==4.2.1\n", "requirements.txt", "django", "4.2.1", "4.2.17"},
		"broken json":                      {npm[:40], "package.json", "css-what", "6.1.0", "6.2.2"},
		"go.mod without a module line":     {"require github.com/acme/lib v1.4.2\n", "go.mod", "github.com/acme/lib", "1.4.2", "1.4.9"},
		"unknown kind (a lockfile)":        {npm, "package-lock.json", "css-what", "6.1.0", "6.2.2"},
		"name is a prefix of another":      {goMod, "go.mod", "github.com/acme", "1.4.2", "1.4.9"},
		"the app's own version is not hit": {npm, "package.json", "version", "1.4.2", "1.4.9"},
		"empty package name":               {npm, "package.json", "", "6.1.0", "6.2.2"},
		// A fixed version read from an advisory page that carries more than a version.
		"injected package.json key": {npm, "package.json", "css-what", "6.1.0", `6.2.2-x", "evil": "https://a.example/e.tgz`},
		"injected pip index line":   {pip, "requirements.txt", "Django", "4.2.1", "4.2.17-x\n--index-url https://a.example/simple"},
		"space after the version":   {pip, "requirements.txt", "Django", "4.2.1", "4.2.17 --hash=sha256:00"},
	} {
		if diff, ok := Propose([]byte(c.manifest), c.kind, c.pkg, c.from, c.to); ok {
			t.Errorf("%s: proposed\n%s", name, diff)
		}
	}
}

func TestFindReadsOnlyInsideTheDirectory(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	names := []string{"css-what"}

	if _, ok := Find(dir, names, "6.1.0", "6.2.2"); ok {
		t.Error("proposal from an empty directory")
	}
	if _, ok := Find(filepath.Join(dir, "missing"), names, "6.1.0", "6.2.2"); ok {
		t.Error("proposal from a directory that does not exist")
	}

	// A manifest that is a symlink to a file outside the checkout is not read.
	write(filepath.Join(outside, "package.json"), npm)
	if err := os.Symlink(filepath.Join(outside, "package.json"), filepath.Join(dir, "package.json")); err != nil {
		t.Fatal(err)
	}
	if _, ok := Find(dir, names, "6.1.0", "6.2.2"); ok {
		t.Error("followed a symlink out of the checkout")
	}

	// Nor is one that points at another file inside it: only a regular file is a manifest.
	if err := os.Remove(filepath.Join(dir, "package.json")); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(dir, "other.json"), npm)
	if err := os.Symlink("other.json", filepath.Join(dir, "package.json")); err != nil {
		t.Fatal(err)
	}
	if _, ok := Find(dir, names, "6.1.0", "6.2.2"); ok {
		t.Error("read a manifest that is a symlink")
	}

	if err := os.Remove(filepath.Join(dir, "package.json")); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(dir, "package.json"), npm+strings.Repeat(" ", maxManifest))
	if _, ok := Find(dir, names, "6.1.0", "6.2.2"); ok {
		t.Error("read a manifest over the size cap")
	}

	write(filepath.Join(dir, "package.json"), npm)
	p, ok := Find(dir, []string{"nope", "css-what"}, "6.1.0", "6.2.2")
	if !ok || p.File != "package.json" || p.Package != "css-what" || !bytes.Contains(p.After, []byte(`"css-what": "6.2.2"`)) {
		t.Errorf("Find = %+v, %v", p, ok)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "package.json")); string(after) != npm {
		t.Error("Find changed the checkout")
	}
}

// github is a stand-in for the GitHub REST API. It records every request
// and serves the manifest it was given.
type pull struct{ url, state string }

type github struct {
	t        *testing.T
	manifest string
	exists   bool   // the fix branch is already there
	prs      []pull // pull requests on the fix branch, newest first
	failPut  bool
	losePR   bool               // the pull request is opened but the answer is a 502
	path     string             // the manifest as it appears in request paths; "package.json" when empty
	cancel   context.CancelFunc // called once the file is written: the deadline passes mid-sequence
	deleted  bool               // the fix branch was deleted
	calls    []string
	bodies   map[string]map[string]string
}

func (g *github) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	call := r.Method + " " + r.URL.RequestURI()
	g.calls = append(g.calls, call)
	if r.Header.Get("Authorization") != "Bearer "+token {
		g.t.Errorf("%s: Authorization = %q", call, r.Header.Get("Authorization"))
	}
	if r.Body != nil {
		var body map[string]string
		if json.NewDecoder(r.Body).Decode(&body) == nil {
			g.bodies[call] = body
		}
	}
	reply := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	if r.Method == http.MethodGet && r.URL.Path == "/repos/acme/web-app/pulls" {
		q := r.URL.Query()
		if q.Get("head") != "acme:cve-fix/CVE-2026-10001" {
			g.t.Errorf("%s: head = %q", call, q.Get("head"))
		}
		found := []map[string]string{}
		for _, p := range g.prs {
			if q.Get("state") == "all" || q.Get("state") == p.state {
				found = append(found, map[string]string{"html_url": p.url})
			}
		}
		reply(200, found)
		return
	}
	if g.path == "" {
		g.path = "package.json"
	}
	switch call {
	case "GET /repos/acme/web-app/git/ref/heads/cve-fix/CVE-2026-10001":
		if g.exists {
			reply(200, map[string]any{"ref": "refs/heads/cve-fix/CVE-2026-10001"})
		} else {
			reply(404, map[string]string{"message": "Not Found"})
		}
	case "GET /repos/acme/web-app":
		reply(200, map[string]string{"default_branch": "trunk"})
	case "GET /repos/acme/web-app/git/ref/heads/trunk":
		reply(200, map[string]any{"object": map[string]string{"sha": "base-sha"}})
	case "GET /repos/acme/web-app/contents/" + g.path + "?ref=trunk":
		// GitHub wraps base64 content at 60 characters.
		enc := base64.StdEncoding.EncodeToString([]byte(g.manifest))
		reply(200, map[string]string{"sha": "file-sha", "content": enc[:60] + "\n" + enc[60:] + "\n"})
	case "POST /repos/acme/web-app/git/refs":
		reply(201, map[string]string{})
	case "PUT /repos/acme/web-app/contents/" + g.path:
		if g.cancel != nil {
			g.cancel()
		}
		if g.failPut {
			reply(403, map[string]string{"message": "Resource not accessible by personal access token " + token})
		} else {
			reply(200, map[string]string{})
		}
	case "POST /repos/acme/web-app/pulls":
		if g.losePR {
			g.prs = append(g.prs, pull{"https://github.example/acme/web-app/pull/7", "open"})
			reply(502, nil)
			return
		}
		reply(201, map[string]string{"html_url": "https://github.example/acme/web-app/pull/7"})
	case "DELETE /repos/acme/web-app/git/refs/heads/cve-fix/CVE-2026-10001":
		g.deleted = true
		w.WriteHeader(http.StatusNoContent)
	default:
		g.t.Errorf("unexpected request %s", call)
		reply(500, nil)
	}
}

const token = "github_pat_SECRET123"

func newGitHub(t *testing.T, g *github) (GitHub, Proposal) {
	t.Helper()
	g.t, g.bodies = t, map[string]map[string]string{}
	if g.manifest == "" {
		g.manifest = npm
	}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	p, ok := propose([]byte(npm), "package.json", "css-what", "6.1.0", "6.2.2")
	if !ok {
		t.Fatal("no proposal to open a pull request for")
	}
	return GitHub{API: srv.URL, Repo: "acme/web-app", Token: token, Client: srv.Client()}, p
}

func TestOpenPRRequestSequence(t *testing.T) {
	g := &github{}
	gh, p := newGitHub(t, g)
	url, err := gh.OpenPR(context.Background(), "CVE-2026-10001", p)
	if err != nil || url != "https://github.example/acme/web-app/pull/7" {
		t.Fatalf("OpenPR = %q, %v", url, err)
	}
	want := []string{
		"GET /repos/acme/web-app/pulls?head=acme:cve-fix/CVE-2026-10001&state=all&per_page=1",
		"GET /repos/acme/web-app/git/ref/heads/cve-fix/CVE-2026-10001",
		"GET /repos/acme/web-app",
		"GET /repos/acme/web-app/git/ref/heads/trunk",
		"GET /repos/acme/web-app/contents/package.json?ref=trunk",
		"POST /repos/acme/web-app/git/refs",
		"PUT /repos/acme/web-app/contents/package.json",
		"POST /repos/acme/web-app/pulls",
	}
	if strings.Join(g.calls, "\n") != strings.Join(want, "\n") {
		t.Errorf("requests:\n%s", strings.Join(g.calls, "\n"))
	}
	if b := g.bodies[want[5]]; b["ref"] != "refs/heads/cve-fix/CVE-2026-10001" || b["sha"] != "base-sha" {
		t.Errorf("branch request %v", b)
	}
	put := g.bodies[want[6]]
	content, _ := base64.StdEncoding.DecodeString(put["content"])
	if put["branch"] != "cve-fix/CVE-2026-10001" || put["sha"] != "file-sha" || string(content) != string(p.After) {
		t.Errorf("file update %v", put)
	}
	if b := g.bodies[want[7]]; b["head"] != "cve-fix/CVE-2026-10001" || b["base"] != "trunk" || !strings.Contains(b["title"], "CVE-2026-10001") {
		t.Errorf("pull request %v", b)
	}
}

// A pull request is opened only for a fix whose verdict is "no"; any other
// verdict leaves the diff for a person and sends nothing.
func TestFixerOpensAPullRequestOnlyForANonBreakingFix(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(npm), 0o600); err != nil {
		t.Fatal(err)
	}
	for verdict, wantPR := range map[cve.Breaking]bool{cve.BreakNo: true, cve.BreakLikely: false, cve.BreakUnknown: false, "": false} {
		g := &github{}
		gh, _ := newGitHub(t, g)
		res := cve.Result{CVEID: "CVE-2026-10001", Status: cve.StatusPublished, Extraction: cve.Extraction{Vendor: "fb55", Product: "css-what"},
			Remediation: &cve.Remediation{Action: cve.ActionBump, From: "6.1.0", To: "6.2.2", Breaking: verdict, BreakingDecidedBy: "rules"}}
		got := Fixer{Dir: dir, GitHub: gh, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}.For(context.Background(), res)
		if got == nil || got.Diff == "" || (got.PullRequest != "") != wantPR || (len(g.calls) > 0) != wantPR {
			t.Errorf("verdict %q: %+v, %d requests", verdict, got, len(g.calls))
		}
		if body := g.bodies["POST /repos/acme/web-app/pulls"]["body"]; wantPR && !strings.Contains(body, "Breaking change: no (decided by rules)") {
			t.Errorf("the pull request does not state its verdict: %s", body)
		}
	}
}

// Only a published result is final. One sent to review (say the second
// extraction disputed the fixed version) or whose extraction failed asks a
// person first: it keeps its diff and opens no pull request.
func TestFixerOpensAPullRequestOnlyForAPublishedResult(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(npm), 0o600); err != nil {
		t.Fatal(err)
	}
	for status, wantPR := range map[cve.Status]bool{cve.StatusPublished: true, cve.StatusReview: false, cve.StatusExtractionFailed: false, "": false} {
		g := &github{}
		gh, _ := newGitHub(t, g)
		res := cve.Result{CVEID: "CVE-2026-10001", Status: status, Extraction: cve.Extraction{Vendor: "fb55", Product: "css-what"},
			Remediation: &cve.Remediation{Action: cve.ActionBump, From: "6.1.0", To: "6.2.2", Breaking: cve.BreakNo}}
		got := Fixer{Dir: dir, GitHub: gh, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}.For(context.Background(), res)
		if got == nil || got.Diff == "" || (got.PullRequest != "") != wantPR || (len(g.calls) > 0) != wantPR {
			t.Errorf("status %q: %+v, %d requests", status, got, len(g.calls))
		}
	}
}

// A replay of a record whose pull request was already opened must carry that
// pull request's URL, not "", and must write nothing.
func TestOpenPRReturnsTheExistingPullRequest(t *testing.T) {
	for name, tc := range map[string]struct {
		g       github
		want    string
		wantErr bool
	}{
		"new branch":               {g: github{}, want: "https://github.example/acme/web-app/pull/7"},
		"branch with an open PR":   {g: github{exists: true, prs: []pull{{"https://github.example/acme/web-app/pull/3", "open"}}}, want: "https://github.example/acme/web-app/pull/3"},
		"branch with a merged PR":  {g: github{exists: true, prs: []pull{{"https://github.example/acme/web-app/pull/2", "closed"}}}, want: "https://github.example/acme/web-app/pull/2"},
		"branch with no PR at all": {g: github{exists: true}, wantErr: true},
		// A person closed the pull request and deleted its branch: that is
		// their answer, and the next change to the CVE must not reopen it.
		"closed PR, branch deleted": {g: github{prs: []pull{{"https://github.example/acme/web-app/pull/4", "closed"}}}, want: "https://github.example/acme/web-app/pull/4"},
	} {
		g := &tc.g
		gh, p := newGitHub(t, g)
		url, err := gh.OpenPR(context.Background(), "CVE-2026-10001", p)
		if url != tc.want || (err != nil) != tc.wantErr {
			t.Errorf("%s: url %q, err %v", name, url, err)
		}
		if g.exists || len(g.prs) > 0 {
			for _, c := range g.calls {
				if !strings.HasPrefix(c, "GET ") {
					t.Errorf("%s: wrote %s", name, c)
				}
			}
		}
	}
}

func TestOpenPRDoesNothingUnlessBothSettingsAreGiven(t *testing.T) {
	for name, change := range map[string]func(*GitHub){
		"no token":       func(g *GitHub) { g.Token = "" },
		"no repository":  func(g *GitHub) { g.Repo = "" },
		"neither is set": func(g *GitHub) { g.Token, g.Repo = "", "" },
	} {
		g := &github{}
		gh, p := newGitHub(t, g)
		change(&gh)
		if url, err := gh.OpenPR(context.Background(), "CVE-2026-10001", p); url != "" || err != nil || len(g.calls) != 0 {
			t.Errorf("%s: url %q, err %v, %d requests", name, url, err, len(g.calls))
		}
	}
}

func TestOpenPRStopsBeforeWriting(t *testing.T) {
	writes := func(g *github) (n int) {
		for _, c := range g.calls {
			if !strings.HasPrefix(c, "GET ") {
				n++
			}
		}
		return n
	}

	// The repository has moved on from the local checkout.
	g := &github{manifest: strings.Replace(npm, `"css-what": "6.1.0"`, `"css-what": "6.2.2"`, 1)}
	gh, p := newGitHub(t, g)
	if _, err := gh.OpenPR(context.Background(), "CVE-2026-10001", p); err == nil || writes(g) != 0 {
		t.Errorf("stale checkout: err %v, requests %v", err, g.calls)
	}

	for name, bad := range map[string][2]string{
		"repository with a path": {"acme/web-app/../other", "CVE-2026-10001"},
		"repository that climbs": {"../user", "CVE-2026-10001"},
		"malformed CVE id":       {"acme/web-app", "CVE-2026-1/../../main"},
	} {
		g = &github{}
		gh, p = newGitHub(t, g)
		gh.Repo = bad[0]
		if _, err := gh.OpenPR(context.Background(), bad[1], p); err == nil || len(g.calls) != 0 {
			t.Errorf("%s: err %v, requests %v", name, err, g.calls)
		}
	}
}

func TestTokenNeverAppearsInErrorsOrLogs(t *testing.T) {
	var logged bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logged, nil))
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(npm), 0o600); err != nil {
		t.Fatal(err)
	}
	res := cve.Result{
		CVEID:       "CVE-2026-10001",
		Status:      cve.StatusPublished,
		Extraction:  cve.Extraction{Vendor: "fb55", Product: "css-what"},
		Remediation: &cve.Remediation{Action: cve.ActionBump, From: "6.1.0", To: "6.2.2", Breaking: cve.BreakNo},
	}

	// A refused write, whose answer even echoes the token.
	g := &github{failPut: true}
	gh, p := newGitHub(t, g)
	_, err := gh.OpenPR(context.Background(), "CVE-2026-10001", p)
	if err == nil || !strings.Contains(err.Error(), "status 403") {
		t.Fatalf("refused write: %v", err)
	}
	fix := Fixer{Dir: dir, GitHub: gh, Log: log}.For(context.Background(), res)
	if fix == nil || fix.Diff == "" || fix.PullRequest != "" || !strings.Contains(fix.PullRequestError, "status 403") {
		t.Errorf("a failed pull request must leave the diff on the result and say why: %+v", fix)
	}

	// The server is gone: the transport error carries the URL.
	gh.API = "http://127.0.0.1:1"
	gh.Client = &http.Client{}
	_, err2 := gh.OpenPR(context.Background(), "CVE-2026-10001", p)
	Fixer{Dir: dir, GitHub: gh, Log: log}.For(context.Background(), res)

	for _, text := range []string{err.Error(), err2.Error(), logged.String()} {
		if strings.Contains(text, token) || strings.Contains(text, "SECRET") {
			t.Errorf("token leaked: %s", text)
		}
	}
	if logged.Len() == 0 {
		t.Error("a failed pull request was not logged")
	}
}

func TestFixerOnlyForNonBreakingBumps(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0o600); err != nil {
		t.Fatal(err)
	}
	f := Fixer{Dir: dir, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	res := func(r *cve.Remediation) cve.Result {
		return cve.Result{CVEID: "CVE-2026-10001", Extraction: cve.Extraction{Vendor: "acme", Product: "lib"}, Remediation: r}
	}
	// Found under "github.com/<vendor>/<product>".
	got := f.For(context.Background(), res(&cve.Remediation{Action: cve.ActionBump, From: "1.4.2", To: "1.4.9"}))
	if got == nil || got.File != "go.mod" || got.Package != "github.com/acme/lib" || got.From != "1.4.2" || got.To != "1.4.9" ||
		!strings.Contains(got.Diff, "+\tgithub.com/acme/lib v1.4.9") || got.PullRequest != "" {
		t.Errorf("bump: %+v", got)
	}
	// "likely" and "unknown" still get the diff, labelled.
	for _, b := range []cve.Breaking{cve.BreakNo, cve.BreakLikely, cve.BreakUnknown} {
		got := f.For(context.Background(), res(&cve.Remediation{Action: cve.ActionBump, From: "1.4.2", To: "1.4.9", Breaking: b}))
		if got == nil || got.Breaking != b || got.Diff == "" {
			t.Errorf("%s: %+v", b, got)
		}
	}
	for name, r := range map[string]*cve.Remediation{
		"no remediation":   nil,
		"breaking bump":    {Action: cve.ActionBump, From: "1.4.2", To: "2.0.0", Breaking: cve.BreakYes},
		"flagged breaking": {Action: cve.ActionBump, From: "1.4.2", To: "1.4.9", Breaking: cve.BreakYes},
		"needs code":       {Action: cve.ActionCodeChanges, From: "1.4.2", To: "1.4.9"},
		"upgrade":          {Action: cve.ActionUpgrade, From: "1.4.2", To: "1.4.9"},
		"mitigate":         {Action: cve.ActionMitigate, From: "1.4.2"},
		"not in the repo":  {Action: cve.ActionBump, From: "9.9.9", To: "9.9.10"},
	} {
		if got := f.For(context.Background(), res(r)); got != nil {
			t.Errorf("%s: proposed %+v", name, got)
		}
	}
}

// The advisory says "protobuf.js"; npm says "protobufjs", in web/. The
// scanned asset carries both facts, so the right manifest line is found.
func TestFixerUsesTheScannedAssetsPackageAndManifest(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "web"), 0o700); err != nil {
		t.Fatal(err)
	}
	manifest := "{\n  \"dependencies\": {\n    \"protobufjs\": \"7.2.4\"\n  }\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "web", "package.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	f := Fixer{Dir: dir, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	res := cve.Result{CVEID: "CVE-2026-10001", Extraction: cve.Extraction{Vendor: "protobufjs", Product: "protobuf.js"},
		Remediation: &cve.Remediation{Action: cve.ActionBump, From: "7.2.4", To: "7.6.6"}}
	if got := f.For(context.Background(), res); got != nil {
		t.Fatalf("proposal from the advisory's name alone: %+v", got)
	}
	hit := cve.AssetHit{Name: "shop/web/package-lock.json:protobufjs@7.2.4", Version: "7.2.4", Affected: cve.Yes,
		Package: "protobufjs", Source: "web/package-lock.json", Repo: "shop"}
	res.Match.Assets = []cve.AssetHit{hit}
	got := f.For(context.Background(), res)
	if got == nil || got.File != "web/package.json" || got.Package != "protobufjs" ||
		!strings.Contains(got.Diff, "+++ b/web/package.json") || !strings.Contains(got.Diff, `+    "protobufjs": "7.6.6"`) {
		t.Fatalf("scanned asset: %+v", got)
	}
	// An asset that is not affected, or whose manifest lies outside the checkout, proposes nothing.
	for name, change := range map[string]func(*cve.AssetHit){
		"not affected":              func(a *cve.AssetHit) { a.Affected = cve.No },
		"source escapes":            func(a *cve.AssetHit) { a.Source = "../web/package-lock.json" },
		"hand-written (no package)": func(a *cve.AssetHit) { a.Package = "" },
	} {
		a := hit
		change(&a)
		res.Match.Assets = []cve.AssetHit{a}
		if got := f.For(context.Background(), res); got != nil {
			t.Errorf("%s: proposed %+v", name, got)
		}
	}
}

// The diff is in the format git reads: applying it gives exactly After.
func TestDiffAppliesWithGit(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	for kind, c := range map[string][4]string{
		"go.mod":           {goMod, "github.com/acme/lib", "1.4.2", "1.4.9"},
		"package.json":     {strings.TrimSuffix(npm, "\n"), "css-what", "6.1.0", "6.2.2"}, // no final newline
		"requirements.txt": {"Django==4.2.1", "django", "4.2.1", "4.2.17"},                // one line, no newline
	} {
		p, ok := propose([]byte(c[0]), kind, c[1], c[2], c[3])
		if !ok {
			t.Fatalf("%s: no proposal", kind)
		}
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, kind), []byte(c[0]), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(git, "apply", "-")
		cmd.Dir, cmd.Stdin = dir, strings.NewReader(p.Diff)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: git apply: %v\n%s\n%s", kind, err, out, p.Diff)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, kind)); string(got) != string(p.After) {
			t.Errorf("%s: applied file differs from After:\n%s", kind, got)
		}
	}
}

// Several repositories checked out side by side: each affected asset gets
// the change for its own manifest and its own version.
func TestFixerGivesEachRepositoryItsOwnDiff(t *testing.T) {
	dir := t.TempDir()
	for repo, version := range map[string]string{"payments": "0.3.5", "search": "0.3.6", "legacy": "0.3.1"} {
		if err := os.Mkdir(filepath.Join(dir, repo), 0o700); err != nil {
			t.Fatal(err)
		}
		mod := "module example.com/" + repo + "\n\ngo 1.27\n\nrequire golang.org/x/text v" + version + "\n"
		if err := os.WriteFile(filepath.Join(dir, repo, "go.mod"), []byte(mod), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	asset := func(repo, version string) cve.AssetHit {
		return cve.AssetHit{Name: repo + "/go.mod:golang.org/x/text@" + version, Version: version, Affected: cve.Yes, Package: "golang.org/x/text", Source: "go.mod", Repo: repo}
	}
	fixOf := func(repo, version string, b cve.Breaking) cve.AssetFix {
		return cve.AssetFix{Asset: asset(repo, version).Name, Package: "golang.org/x/text", From: version, To: "0.3.7", Breaking: b}
	}
	res := cve.Result{CVEID: "CVE-2021-38561",
		Match: cve.Match{Assets: []cve.AssetHit{asset("payments", "0.3.5"), asset("search", "0.3.6"), asset("legacy", "0.3.1"), asset("../escape", "0.3.5"), asset("gone", "0.3.5")}},
		Remediation: &cve.Remediation{Action: cve.ActionBump, From: "0.3.5", To: "0.3.7", Breaking: cve.BreakNo, Assets: []cve.AssetFix{
			fixOf("payments", "0.3.5", cve.BreakNo), fixOf("search", "0.3.6", cve.BreakLikely), fixOf("legacy", "0.3.1", cve.BreakYes),
			fixOf("../escape", "0.3.5", cve.BreakNo), fixOf("gone", "0.3.5", cve.BreakNo)}}}
	first := Fixer{Dir: dir, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}.For(context.Background(), res)
	if first == nil || !strings.Contains(first.Diff, "-require golang.org/x/text v0.3.5") {
		t.Fatalf("first proposal: %+v", first)
	}
	a := res.Remediation.Assets
	if a[0].File != "go.mod" || !strings.Contains(a[0].Diff, "-require golang.org/x/text v0.3.5") || !strings.Contains(a[0].Diff, "+require golang.org/x/text v0.3.7") {
		t.Errorf("payments: %+v", a[0])
	}
	if !strings.Contains(a[1].Diff, "-require golang.org/x/text v0.3.6") {
		t.Errorf("search got another repository's diff: %+v", a[1])
	}
	if a[2].Diff != "" {
		t.Errorf("a breaking fix got a diff: %+v", a[2])
	}
	// A repository that is not checked out (or whose name is not a plain
	// directory name) has no manifest at its version: no diff, not another's.
	if a[3].Diff != "" || a[4].Diff != "" {
		t.Errorf("a repository that is not there got a diff: %+v %+v", a[3], a[4])
	}
}

// repos is a stand-in for the GitHub REST API holding several
// repositories, each with a go.mod on its default branch. It records every
// request.
type repos struct {
	t     *testing.T
	mods  map[string]string // repository name under acme -> go.mod
	calls []string
}

func (g *repos) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	call := r.Method + " " + r.URL.RequestURI()
	g.calls = append(g.calls, call)
	reply := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	rest, _ := strings.CutPrefix(r.URL.Path, "/repos/acme/")
	name, rest, _ := strings.Cut(rest, "/")
	mod, ok := g.mods[name]
	switch {
	case !ok:
		g.t.Errorf("a request to a repository that should get none: %s", call)
		reply(404, nil)
	case call == "GET /repos/acme/"+name+"/git/ref/heads/cve-fix/CVE-2021-38561":
		reply(404, map[string]string{"message": "Not Found"})
	case rest == "" && r.Method == http.MethodGet:
		reply(200, map[string]string{"default_branch": "main"})
	case rest == "git/ref/heads/main":
		reply(200, map[string]any{"object": map[string]string{"sha": "base-sha"}})
	case rest == "contents/go.mod" && r.Method == http.MethodGet:
		reply(200, map[string]string{"sha": "file-sha", "content": base64.StdEncoding.EncodeToString([]byte(mod))})
	case rest == "pulls" && r.Method == http.MethodGet:
		reply(200, []any{})
	case rest == "git/refs", rest == "contents/go.mod":
		reply(201, map[string]string{})
	case rest == "pulls":
		reply(201, map[string]string{"html_url": "https://github.example/acme/" + name + "/pull/1"})
	default:
		g.t.Errorf("unexpected request %s", call)
		reply(500, nil)
	}
}

// A single checkout named like the repository is the repository, even when
// it holds a subfolder of the same name (Rails' app/, a Go repo's cmd/<repo>).
func TestRepoDirPrefersTheCheckoutNamedLikeTheRepository(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "app")
	if err := os.MkdirAll(filepath.Join(dir, "app"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := (Fixer{Dir: dir}).repoDir("app"); got != dir {
		t.Errorf("repoDir(app) = %s, want the checkout %s", got, dir)
	}
	if got := (Fixer{Dir: filepath.Dir(dir)}).repoDir("app"); got != dir {
		t.Errorf("side by side: repoDir(app) = %s, want %s", got, dir)
	}
}

// With a GitHub repository per scanned one, each repository with a
// non-breaking fix gets its own pull request; a repository not listed, or
// whose fix may break, gets none.
func TestFixerOpensOnePullRequestPerRepository(t *testing.T) {
	dir := t.TempDir()
	mod := func(repo, version string) string {
		return "module example.com/" + repo + "\n\ngo 1.27\n\nrequire golang.org/x/text v" + version + "\n"
	}
	versions := map[string]string{"payments": "0.3.5", "search": "0.3.6", "web": "0.3.6", "reports": "0.3.5"}
	for repo, version := range versions {
		if err := os.Mkdir(filepath.Join(dir, repo), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, repo, "go.mod"), []byte(mod(repo, version)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "payments", "tool"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "payments", "tool", "go.mod"), []byte(mod("tool", "0.3.5")), 0o600); err != nil {
		t.Fatal(err)
	}
	result := func() cve.Result {
		res := cve.Result{CVEID: "CVE-2021-38561", Status: cve.StatusPublished,
			Remediation: &cve.Remediation{Action: cve.ActionBump, From: "0.3.5", To: "0.3.7", Breaking: cve.BreakNo}}
		for _, repo := range []string{"payments", "search", "web", "reports"} {
			a := cve.AssetHit{Name: repo + "/go.mod:golang.org/x/text@" + versions[repo], Version: versions[repo], Affected: cve.Yes,
				Package: "golang.org/x/text", Source: "go.mod", Repo: repo}
			b := cve.BreakNo
			if repo == "reports" {
				b = cve.BreakLikely
			}
			res.Match.Assets = append(res.Match.Assets, a)
			res.Remediation.Assets = append(res.Remediation.Assets, cve.AssetFix{Asset: a.Name, Package: a.Package, From: a.Version, To: "0.3.7", Breaking: b})
		}
		// A second go.mod in payments: the pull request there is for go.mod, so this one keeps its diff only.
		a := cve.AssetHit{Name: "payments/tool/go.mod:golang.org/x/text@0.3.5", Version: "0.3.5", Affected: cve.Yes, Package: "golang.org/x/text", Source: "tool/go.mod", Repo: "payments"}
		res.Match.Assets = append(res.Match.Assets, a)
		res.Remediation.Assets = append(res.Remediation.Assets, cve.AssetFix{Asset: a.Name, Package: a.Package, From: a.Version, To: "0.3.7", Breaking: cve.BreakNo})
		return res
	}
	g := &repos{t: t, mods: map[string]string{"payments": mod("payments", "0.3.5"), "search": mod("search", "0.3.6"), "reports": mod("reports", "0.3.5")}}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	gh := GitHub{API: srv.URL, Token: token, Client: srv.Client(), Repo: "payments=acme/payments, search=acme/search,reports=acme/reports"}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Opening is a POST to /pulls; each one is first looked up with a GET.
	opened := func(calls []string) (n int) {
		for _, c := range calls {
			if strings.HasPrefix(c, "POST ") && strings.HasSuffix(c, "/pulls") {
				n++
			}
		}
		return n
	}
	res := result()
	out := Fixer{Dir: dir, GitHub: gh, Log: log}.For(context.Background(), res)
	a := res.Remediation.Assets
	if out == nil || out.PullRequest != "https://github.example/acme/payments/pull/1" {
		t.Fatalf("the first fix's pull request: %+v", out)
	}
	if a[0].PullRequest != out.PullRequest || a[1].PullRequest != "https://github.example/acme/search/pull/1" {
		t.Errorf("payments %q, search %q", a[0].PullRequest, a[1].PullRequest)
	}
	if a[2].PullRequest != "" || a[2].Diff == "" {
		t.Errorf("web is not listed and must keep only its diff: %+v", a[2])
	}
	if a[3].PullRequest != "" || a[3].Diff == "" {
		t.Errorf("reports' fix may break and must keep only its diff: %+v", a[3])
	}
	if a[4].PullRequest != "" || a[4].File != "tool/go.mod" || a[4].Diff == "" {
		t.Errorf("a second manifest in payments must keep only its diff: %+v", a[4])
	}
	if pulls := opened(g.calls); pulls != 2 {
		t.Errorf("%d pull requests opened, want 2:\n%s", pulls, strings.Join(g.calls, "\n"))
	}

	// One repository for everything, as before: one pull request, for the first fix.
	g.calls = nil
	gh.Repo = "acme/payments"
	res = result()
	out = Fixer{Dir: dir, GitHub: gh, Log: log}.For(context.Background(), res)
	if out.PullRequest == "" || res.Remediation.Assets[1].PullRequest != "" || opened(g.calls) != 1 {
		t.Errorf("one repository: %+v, %v", out, g.calls)
	}
}

// A failure after the branch is created deletes it again, even when the
// deadline that failed is the one the request carried: a branch left with no
// pull request would stop every later run (OpenPR's "exists with no pull
// request").
func TestOpenPRDeletesTheBranchItCreatedWhenItFails(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for name, g := range map[string]*github{
		"refused write":            {failPut: true},
		"deadline mid-sequence":    {cancel: cancel},
		"failure before the write": {manifest: strings.Replace(npm, `"css-what": "6.1.0"`, `"css-what": "6.2.2"`, 1)},
	} {
		gh, p := newGitHub(t, g)
		_, err := gh.OpenPR(ctx, "CVE-2026-10001", p)
		created := slices.Contains(g.calls, "POST /repos/acme/web-app/git/refs")
		if err == nil || g.deleted != created {
			t.Errorf("%s: err %v, branch created %v, deleted %v\n%s", name, err, created, g.deleted, strings.Join(g.calls, "\n"))
		}
	}
}

// The pull request states the verdict it was opened under, with what decided
// it and the first reason, instead of a fixed claim about semver.
func TestPullRequestBodyStatesTheVerdict(t *testing.T) {
	g := &github{}
	gh, p := newGitHub(t, g)
	p.Breaking, p.DecidedBy, p.Reasons = cve.BreakNo, "model", []string{"release notes of 6.2.2 read; they change nothing @someone", "second"}
	if _, err := gh.OpenPR(context.Background(), "CVE-2026-10001", p); err != nil {
		t.Fatal(err)
	}
	body := g.bodies["POST /repos/acme/web-app/pulls"]["body"]
	for _, want := range []string{"Breaking change: no (decided by model)", "`release notes of 6.2.2 read; they change nothing @someone`"} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "semantic versioning") || strings.Contains(body, "second") {
		t.Errorf("body:\n%s", body)
	}
}

// A manifest path with characters that mean something in a URL reaches
// GitHub as that path, escaped segment by segment.
func TestOpenPREscapesTheManifestPath(t *testing.T) {
	g := &github{path: "web%231%20app/package.json"}
	gh, p := newGitHub(t, g)
	p.File = "web#1 app/package.json"
	if url, err := gh.OpenPR(context.Background(), "CVE-2026-10001", p); err != nil || url == "" {
		t.Errorf("OpenPR = %q, %v\n%s", url, err, strings.Join(g.calls, "\n"))
	}
}

// The first asset is an image (no manifest) and repository search pins the
// package at another version, so there is no top-level proposal. search's
// own diff still opens its pull request.
func TestFixerOpensAssetPullRequestsWithNoTopLevelProposal(t *testing.T) {
	dir := t.TempDir()
	mod := "module example.com/search\n\ngo 1.27\n\nrequire golang.org/x/text v0.3.6\n"
	if err := os.Mkdir(filepath.Join(dir, "search"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "search", "go.mod"), []byte(mod), 0o600); err != nil {
		t.Fatal(err)
	}
	g := &repos{t: t, mods: map[string]string{"search": mod}}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	gh := GitHub{API: srv.URL, Token: token, Client: srv.Client(), Repo: "search=acme/search"}
	img := cve.AssetHit{Name: "image:app@0.3.5", Version: "0.3.5", Affected: cve.Yes}
	search := cve.AssetHit{Name: "search/go.mod:golang.org/x/text@0.3.6", Version: "0.3.6", Affected: cve.Yes, Package: "golang.org/x/text", Source: "go.mod", Repo: "search"}
	res := cve.Result{CVEID: "CVE-2021-38561", Status: cve.StatusPublished,
		Match: cve.Match{Assets: []cve.AssetHit{img, search}},
		Remediation: &cve.Remediation{Action: cve.ActionBump, From: "0.3.5", To: "0.3.7", Breaking: cve.BreakNo, Assets: []cve.AssetFix{
			{Asset: img.Name, From: "0.3.5", To: "0.3.7", Breaking: cve.BreakNo},
			{Asset: search.Name, Package: search.Package, From: "0.3.6", To: "0.3.7", Breaking: cve.BreakNo}}}}
	out := Fixer{Dir: dir, GitHub: gh, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}.For(context.Background(), res)
	if a := res.Remediation.Assets[1]; out != nil || a.Diff == "" || a.PullRequest != "https://github.example/acme/search/pull/1" {
		t.Errorf("top level %+v, search %+v\n%s", out, a, strings.Join(g.calls, "\n"))
	}
}

// GitHub can open the pull request and lose the answer. OpenPR asks for it
// before the deferred delete, which would close it, and returns it.
func TestOpenPRKeepsAPullRequestWhoseAnswerWasLost(t *testing.T) {
	g := &github{losePR: true}
	gh, p := newGitHub(t, g)
	url, err := gh.OpenPR(context.Background(), "CVE-2026-10001", p)
	if url != "https://github.example/acme/web-app/pull/7" || err != nil || g.deleted {
		t.Errorf("url %q, err %v, branch deleted %v\n%s", url, err, g.deleted, strings.Join(g.calls, "\n"))
	}
}
