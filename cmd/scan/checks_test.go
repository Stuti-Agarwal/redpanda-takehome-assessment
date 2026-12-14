// vulns: what is sent to OSV and the report's order, against recorded responses with no network. reach: a repository where nothing could be scanned is an error, a linked root is followed, and the real go command with the untrusted environment starts no git and fetches no toolchain. image: the scanner's command line.
// The OSV responses are the ones in internal/osv/testdata, recorded from api.osv.dev on 10 December 2026.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"cvetriage/internal/match"
	"cvetriage/internal/osv"
	"cvetriage/internal/reach"
	"cvetriage/internal/scan"
)

// recorded answers api.osv.dev requests from the recorded files and keeps
// what was sent.
type recorded struct {
	mu   sync.Mutex
	sent []string
}

func (r *recorded) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme+"://"+req.URL.Host != osv.Host {
		return nil, errors.New("request to a host other than " + osv.Host + ": " + req.URL.String())
	}
	name := filepath.Base(req.URL.Path) + ".json"
	if req.Method == http.MethodPost {
		b, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		r.sent = append(r.sent, string(b))
		r.mu.Unlock()
	}
	f, err := os.Open(filepath.Join("../../internal/osv/testdata", name))
	if err != nil {
		return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}, nil
	}
	return &http.Response{StatusCode: 200, Body: f, Header: http.Header{}}, nil
}

func scanned(repo, source, pkg, version, eco, name string) scan.Asset {
	return scan.Asset{Asset: match.Asset{Name: repo + "/" + source + ":" + pkg + "@" + version, Product: pkg, Version: version, Package: pkg, Source: source, Repo: repo},
		OSVEcosystem: eco, OSVName: name}
}

func TestCheckSendsOnlyPackageIdentity(t *testing.T) {
	assets := []scan.Asset{
		scanned("secret-repo", "api/poetry.lock", "jinja2", "3.1.2", "PyPI", "jinja2"),
		scanned("other-repo", "poetry.lock", "jinja2", "3.1.2", "PyPI", "jinja2"), // the same package version: asked once
		scanned("alpine:3.14.0", "image:alpine:3.14.0@sha256:ad", "apk-tools", "2.12.5-r1", "Alpine:v3.14", "apk-tools"),
		scanned("billing-svc", "bom.cdx.json", "org.apache.logging.log4j:log4j-core", "2.17.1", "Maven", "org.apache.logging.log4j:log4j-core"),
		scanned("secret-repo", "api/poetry.lock", "markupsafe", "2.1.3", "PyPI", "markupsafe"),
		scanned("secret-repo", "requirements.txt", "requests", "", "PyPI", "requests"), // no version: not asked
		{Asset: match.Asset{Name: "fw-edge", Product: "FortiOS", Version: "7.4.4"}},    // declared: not asked
	}
	rt := &recorded{}
	report, err := check(context.Background(), osv.Client{HTTP: &http.Client{Transport: rt}}, nil, assets)
	if err != nil {
		t.Fatal(err)
	}
	if len(rt.sent) != 1 {
		t.Fatalf("%d query requests", len(rt.sent))
	}
	for _, private := range []string{"secret-repo", "other-repo", "poetry.lock", "billing-svc", "sha256", "fw-edge", "FortiOS", "requests"} {
		if strings.Contains(rt.sent[0], private) {
			t.Errorf("%q was sent to OSV: %s", private, rt.sent[0])
		}
	}
	if report.Checked != 4 || len(report.Vulns) != 4 {
		t.Fatalf("checked %d, findings %d", report.Checked, len(report.Vulns))
	}
	var got []string
	for _, v := range report.Vulns {
		got = append(got, v.Repo+" "+v.Package+" "+v.ID+" "+strings.Join(v.CVEs, ",")+" "+v.Fixed)
	}
	want := []string{
		"alpine:3.14.0 apk-tools ALPINE-CVE-2021-36159 CVE-2021-36159 2.12.6-r0",
		"billing-svc org.apache.logging.log4j:log4j-core GHSA-vc5p-v9hr-52mj CVE-2025-68161 2.25.3",
		"other-repo jinja2 GHSA-h5c8-rqwp-cp95 CVE-2024-22195 3.1.3",
		"secret-repo jinja2 GHSA-h5c8-rqwp-cp95 CVE-2024-22195 3.1.3",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("report:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	again, _ := check(context.Background(), osv.Client{HTTP: &http.Client{Transport: &recorded{}}}, nil, assets)
	a, _ := json.Marshal(report)
	b, _ := json.Marshal(again)
	if string(a) != string(b) {
		t.Error("two runs gave different reports")
	}
	// Names on the skip list are never sent: with all of them listed, no request is made.
	path := filepath.Join(t.TempDir(), "skip.json")
	os.WriteFile(path, []byte(`{"skip": ["^(?:jinja2|apk-tools|markupsafe)$", "^org\\.apache\\..+$"]}`), 0o600)
	skip, err := loadSkip(path)
	if err != nil {
		t.Fatal(err)
	}
	rt = &recorded{}
	report, err = check(context.Background(), osv.Client{HTTP: &http.Client{Transport: rt}}, skip, assets)
	if err != nil || len(rt.sent) != 0 || report.Checked != 0 || len(report.Vulns) != 0 {
		t.Errorf("all skipped: %v, %d requests, checked %d, findings %d", err, len(rt.sent), report.Checked, len(report.Vulns))
	}
}

func TestVulnsOfflineWritesNothing(t *testing.T) {
	out := filepath.Join(t.TempDir(), "vulns.json")
	if err := vulns([]string{"-offline", "-inventory", "does-not-matter.json", "-out", out}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("offline run wrote a report; an absent report is how \"not checked\" is told from \"nothing found\"")
	}
}

func TestReachFailsWhenNothingCouldBeScanned(t *testing.T) {
	real := scanModule
	defer func() { scanModule = real }()
	repo := t.TempDir()
	// b/testdata/c is a fixture the go command never builds: not scanned.
	for _, dir := range []string{"a", "b", "b/testdata/c"} {
		os.MkdirAll(filepath.Join(repo, dir), 0o700)
		os.WriteFile(filepath.Join(repo, dir, "go.mod"), []byte("module example.com/"+dir+"\n"), 0o600)
	}
	out := filepath.Join(t.TempDir(), "reach.json")

	scanModule = func(context.Context, string, []string) ([]reach.Finding, error) {
		return nil, errors.New("does not build")
	}
	if err := runReach([]string{"-repo", repo, "-out", out}); err == nil {
		t.Error("every module skipped: no error")
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("a report was written although nothing was scanned")
	}

	// One module scanned is enough; the other is listed as skipped.
	scanModule = func(_ context.Context, dir string, _ []string) ([]reach.Finding, error) {
		if filepath.Base(dir) == "a" {
			return nil, errors.New("does not build")
		}
		return []reach.Finding{{CVE: "CVE-2021-38561", Module: "golang.org/x/text", Reachable: "yes"}}, nil
	}
	if err := runReach([]string{"-repo", repo, "-out", out}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	var report reach.Report
	if err := json.Unmarshal(b, &report); err != nil || len(report.Findings) != 1 || report.Findings[0].Source != "b/go.mod" || strings.Join(report.Skipped, ",") != "a/go.mod" {
		t.Errorf("report: %s (%v)", b, err)
	}
}

// A linked repository root is followed, as the inventory follows it: through
// the link the module is still found, not reported as "no Go module", and the
// default name is the target's, as on the inventory's assets.
func TestReachFollowsALinkedRoot(t *testing.T) {
	real := scanModule
	defer func() { scanModule = real }()
	scanModule = func(context.Context, string, []string) ([]reach.Finding, error) {
		return []reach.Finding{{CVE: "CVE-2021-38561", Module: "golang.org/x/text", Reachable: "yes"}}, nil
	}
	repo := t.TempDir()
	os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/a\n"), 0o600)
	link := filepath.Join(t.TempDir(), "repo")
	if err := os.Symlink(repo, link); err != nil {
		t.Fatal(err)
	}
	report, err := reachRepo(t.Context(), link, "", nil)
	if err != nil || len(report.Findings) != 1 || report.Findings[0].Source != "go.mod" || report.Repo != filepath.Base(repo) {
		t.Errorf("linked root: %+v, %v", report, err)
	}
}

// The real go command, run by goModGraph with the untrusted environment on a
// go.mod nobody here wrote: a module the proxy does not serve starts no git,
// and a newer go line fetches no toolchain. The proxy is a local server that
// serves nothing and git is a stand-in that records being started, so no
// network is needed. It checks what go does, not what the list holds.
func TestUntrustedGoStartsNoGitAndFetchesNoToolchain(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.Path)
		mu.Unlock()
		http.NotFound(w, r)
	}))
	defer proxy.Close()
	bin, started := t.TempDir(), filepath.Join(t.TempDir(), "git-started")
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\ntouch '"+started+"'\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("GOPROXY", proxy.URL+",direct") // a 404 sends go on to direct, as from proxy.golang.org
	t.Setenv("GOSUMDB", "off")
	t.Setenv("GOMODCACHE", t.TempDir())
	t.Setenv("GOTOOLCHAIN", "auto") // go's default: untrusted must override it
	t.Setenv("GOVCS", "")           // go's default: git allowed for public modules
	for name, gomod := range map[string]string{
		// github.com paths map to git with no lookup, so no DNS is needed.
		"missing module": "module example.com/m\n\ngo 1.21\n\nrequire github.com/nobody/absent v1.0.0\n",
		"newer go line":  "module example.com/m\n\ngo 1.999\n",
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(gomod), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := goModGraph(t.Context(), dir); err == nil {
			t.Errorf("%s: go mod graph succeeded", name)
		}
	}
	if _, err := os.Stat(started); err == nil {
		t.Error("go started git for a module the proxy does not serve")
	}
	for _, p := range asked {
		if strings.Contains(p, "golang.org/toolchain") {
			t.Errorf("go asked the proxy for a toolchain: %s", p)
		}
	}
}

func TestImageRejectsARefThatIsAFlag(t *testing.T) {
	for _, ref := range []string{"--privileged", "alpine -v /:/host"} {
		if err := image([]string{"-ref=" + ref, "-out", filepath.Join(t.TempDir(), "x.json")}); err == nil || !strings.Contains(err.Error(), "not an image reference") {
			t.Errorf("%q: %v", ref, err)
		}
	}
}

// syft's output is read under the manifest cap: more is refused, not held in
// memory. docker is a stand-in on PATH that writes one byte over the cap
// (maxBytes in internal/scan, 32 MiB).
func TestImageRefusesOutputOverTheCap(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte("#!/bin/sh\nexec head -c 33554433 /dev/zero\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	tarball := filepath.Join(t.TempDir(), "image.tar") // a file: no `docker image inspect`
	if err := os.WriteFile(tarball, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := imageSBOM(t.Context(), tarball); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("syft output over the cap: %v", err)
	}
}

// An image in the daemon is saved to a file for the scanner; the scanner
// never gets the socket, which accepts every API call even mounted read-only.
// docker is a stand-in on PATH that records its arguments.
func TestImageGivesTheScannerNoSocket(t *testing.T) {
	bin, calls := t.TempDir(), filepath.Join(t.TempDir(), "calls")
	script := "#!/bin/sh\necho \"$*\" >> '" + calls + "'\ncase \"$1 $2\" in\n" +
		"'image inspect') echo sha256:ad ;;\n" +
		"'image save') : > \"$4\" ;;\n" +
		"run*) echo '{\"bomFormat\": \"CycloneDX\", \"components\": []}' ;;\nesac\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if _, _, err := imageSBOM(t.Context(), "alpine:3.14.0"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(calls)
	if strings.Contains(string(b), "docker.sock") || !strings.Contains(string(b), "image save -o ") {
		t.Errorf("docker calls:\n%s", b)
	}
}

func TestSyftArgs(t *testing.T) {
	daemon := strings.Join(syftArgs("/cache/image.tar", "alpine:3.14.0", "sha256:ad"), " ")
	tarball := strings.Join(syftArgs("/data/x.tar", "x.tar", ""), " ")
	for name, cmd := range map[string]string{"daemon": daemon, "tarball": tarball} {
		if !strings.Contains(cmd, "--network none") || !strings.Contains(cmd, "@sha256:") || strings.Contains(cmd, ":latest") || !strings.Contains(cmd, "-o cyclonedx-json") ||
			!strings.Contains(cmd, "docker-archive:/in/image.tar") || strings.Contains(cmd, "docker.sock") {
			t.Errorf("%s: %s", name, cmd)
		}
	}
	if !strings.Contains(daemon, "/cache/image.tar:/in/image.tar:ro") || !strings.Contains(daemon, "--source-name alpine:3.14.0 --source-version sha256:ad") {
		t.Errorf("daemon: %s", daemon)
	}
	if !strings.Contains(tarball, "/data/x.tar:/in/image.tar:ro") || !strings.Contains(tarball, "--source-name x.tar") || strings.Contains(tarball, "--source-version") {
		t.Errorf("tarball: %s", tarball)
	}
}
