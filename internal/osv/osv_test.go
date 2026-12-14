// Client: against a stand-in server that replays responses recorded from api.osv.dev on 10 December 2026 (testdata/; long prose and per-version lists trimmed).
// Covers what is sent, retries on 429 and 5xx, final errors, pagination, the size cap; NewVuln's CVE and fixed-version rules; Index lookups.
// No test here touches the network.

package osv

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"cvetriage/internal/match"
	"cvetriage/internal/retry"
)

var (
	jinja  = Package{"PyPI", "jinja2", "3.1.2"}
	apk    = Package{"Alpine:v3.14", "apk-tools", "2.12.5-r1"}
	log4j  = Package{"Maven", "org.apache.logging.log4j:log4j-core", "2.17.1"}
	markup = Package{"PyPI", "markupsafe", "2.1.3"}
)

// server replays the recorded files. fail maps a path to statuses served
// before the real answer.
type server struct {
	mu     sync.Mutex
	bodies []string // every request body
	paths  []string
	fail   map[string][]int
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.bodies, s.paths = append(s.bodies, string(b)), append(s.paths, r.Method+" "+r.URL.Path)
	var status int
	if q := s.fail[r.URL.Path]; len(q) > 0 {
		status, s.fail[r.URL.Path] = q[0], q[1:]
	}
	s.mu.Unlock()
	if status != 0 {
		http.Error(w, "busy", status)
		return
	}
	name := "querybatch.json"
	if id, ok := strings.CutPrefix(r.URL.Path, "/v1/vulns/"); ok {
		name = filepath.Base(id) + ".json"
	} else if r.URL.Path != "/v1/querybatch" {
		http.NotFound(w, r)
		return
	}
	file, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	_, _ = w.Write(file)
}

func client(t *testing.T, s *server) Client {
	t.Helper()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return Client{HTTP: srv.Client(), Retry: retry.Policy{Attempts: 3, Base: time.Millisecond, Max: time.Millisecond}, base: srv.URL}
}

func TestCheckRecordedResponses(t *testing.T) {
	s := &server{}
	got, err := client(t, s).Check(context.Background(), []Package{jinja, apk, log4j, markup})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || len(got[markup]) != 0 {
		t.Fatalf("packages with advisories: %d, markupsafe: %v", len(got), got[markup])
	}
	for p, id := range map[Package]string{jinja: "GHSA-h5c8-rqwp-cp95", apk: "ALPINE-CVE-2021-36159", log4j: "GHSA-vc5p-v9hr-52mj"} {
		if len(got[p]) != 1 || got[p][0].ID != id || len(got[p][0].Affected) == 0 {
			t.Errorf("%v: %+v", p, got[p])
		}
	}
	// Exactly ecosystem, name and version leave the machine.
	var sent struct {
		Queries []map[string]any `json:"queries"`
	}
	if err := json.Unmarshal([]byte(s.bodies[0]), &sent); err != nil || len(sent.Queries) != 4 {
		t.Fatalf("request %q: %v", s.bodies[0], err)
	}
	want := `{"package":{"ecosystem":"PyPI","name":"jinja2"},"version":"3.1.2"}`
	if b, _ := json.Marshal(sent.Queries[0]); string(b) != want {
		t.Errorf("query = %s, want %s", b, want)
	}
	if len(s.paths) != 4 { // one batch, three advisories
		t.Errorf("requests: %v", s.paths)
	}
}

func TestCheckRetriesThenGivesUp(t *testing.T) {
	// A 429 and a 503 are tried again.
	s := &server{fail: map[string][]int{"/v1/querybatch": {429}, "/v1/vulns/GHSA-h5c8-rqwp-cp95": {503}}}
	if got, err := client(t, s).Check(context.Background(), []Package{jinja, apk, log4j, markup}); err != nil || len(got) != 3 {
		t.Fatalf("after retries: %d packages, %v", len(got), err)
	}
	// An advisory that never loads fails the whole check: a partial answer
	// would read as "nothing found" for the rest.
	s = &server{fail: map[string][]int{"/v1/vulns/ALPINE-CVE-2021-36159": {500, 500, 500}}}
	if got, err := client(t, s).Check(context.Background(), []Package{jinja, apk, log4j, markup}); err == nil || got != nil {
		t.Errorf("server error: %v, %v", got, err)
	}
	// A 400 is not retried.
	s = &server{fail: map[string][]int{"/v1/querybatch": {400, 400}}}
	if _, err := client(t, s).Check(context.Background(), []Package{jinja}); err == nil || len(s.paths) != 1 {
		t.Errorf("bad request: err %v after %d requests", err, len(s.paths))
	}
}

func TestCheckFollowsPagesAndRejectsOddAnswers(t *testing.T) {
	page := 0
	reply := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" {
			_, _ = w.Write([]byte(`{"id":"X-` + filepath.Base(r.URL.Path) + `"}`))
			return
		}
		if reply != "" {
			_, _ = w.Write([]byte(reply))
			return
		}
		b, _ := io.ReadAll(r.Body)
		page++
		switch {
		case page == 1:
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"A"}],"next_page_token":"t1"},{"vulns":[{"id":"B"}]}]}`))
		case strings.Contains(string(b), `"page_token":"t1"`) && !strings.Contains(string(b), "markupsafe"):
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"C"}]}]}`))
		default:
			http.Error(w, "unexpected second page request: "+string(b), 400)
		}
	}))
	defer srv.Close()
	c := Client{HTTP: srv.Client(), Retry: retry.Policy{Attempts: 1}, base: srv.URL}
	got, err := c.Check(context.Background(), []Package{jinja, markup})
	if err != nil || len(got[jinja]) != 2 || len(got[markup]) != 1 {
		t.Fatalf("pages: %+v, %v", got, err)
	}
	for name, body := range map[string]string{
		"fewer results than queries": `{"results":[{}]}`,
		"not JSON":                   `<html>`,
		"over the size cap":          `{"results":[{},{}],"pad":"` + strings.Repeat("x", maxBody) + `"}`,
		"pages without end":          `{"results":[{"next_page_token":"again"},{"next_page_token":"again"}]}`,
	} {
		reply = body
		if _, err := c.Check(context.Background(), []Package{jinja, markup}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func advisory(t *testing.T, id string) Advisory {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var a Advisory
	if err := json.Unmarshal(b, &a); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestNewVuln(t *testing.T) {
	// A language package: CVE from the aliases, fixed version by comparison.
	v := NewVuln(match.Asset{Repo: "shop", Source: "api/poetry.lock", Package: "Jinja2", Version: "3.1.2"}, Package{"PyPI", "Jinja2", "3.1.2"}, advisory(t, "GHSA-h5c8-rqwp-cp95"))
	if strings.Join(v.CVEs, ",") != "CVE-2024-22195" || v.Fixed != "3.1.3" || v.Repo != "shop" || v.Source != "api/poetry.lock" || len(v.Ranges) == 0 {
		t.Errorf("jinja2: %+v", v)
	}
	// Maven: the group:artifact name links to the CVE that NVD files under "Apache Log4j".
	v = NewVuln(match.Asset{Package: log4j.Name, Version: "2.17.1"}, log4j, advisory(t, "GHSA-vc5p-v9hr-52mj"))
	if strings.Join(v.CVEs, ",") != "CVE-2025-68161" || v.Fixed != "2.25.3" {
		t.Errorf("log4j: %+v", v)
	}
	// A distribution package: the CVE is in "upstream", only the entry for
	// our release counts, and its fixed version is copied, never compared.
	adv := advisory(t, "ALPINE-CVE-2021-36159")
	v = NewVuln(match.Asset{Package: "apk-tools", Version: "2.12.5-r1"}, apk, adv)
	if strings.Join(v.CVEs, ",") != "CVE-2021-36159" || v.Fixed != "2.12.6-r0" || len(v.Ranges) != 1 {
		t.Errorf("apk-tools: %+v", v)
	}
	// Two fixed versions in a distribution entry: which applies is not ours to work out.
	for i := range adv.Affected {
		if adv.Affected[i].Package.Ecosystem == apk.Ecosystem {
			adv.Affected[i].Ranges = append(adv.Affected[i].Ranges, adv.Affected[i].Ranges[0])
			adv.Affected[i].Ranges[1].Events = []struct {
				Introduced   string `json:"introduced,omitempty"`
				Fixed        string `json:"fixed,omitempty"`
				LastAffected string `json:"last_affected,omitempty"`
			}{{Introduced: "3.0"}, {Fixed: "3.0.1-r0"}}
		}
	}
	if v = NewVuln(match.Asset{Package: "apk-tools", Version: "2.12.5-r1"}, apk, adv); v.Fixed != "" {
		t.Errorf("two distribution fixes: picked %q", v.Fixed)
	}
	// A language package picks the lowest fix above the version in use.
	multi := advisory(t, "GHSA-h5c8-rqwp-cp95")
	multi.Affected[0].Ranges[0].Events = append(multi.Affected[0].Ranges[0].Events, struct {
		Introduced   string `json:"introduced,omitempty"`
		Fixed        string `json:"fixed,omitempty"`
		LastAffected string `json:"last_affected,omitempty"`
	}{Fixed: "2.11.3"}, struct {
		Introduced   string `json:"introduced,omitempty"`
		Fixed        string `json:"fixed,omitempty"`
		LastAffected string `json:"last_affected,omitempty"`
	}{Fixed: "3.2.0"})
	if v = NewVuln(match.Asset{Package: "jinja2", Version: "3.1.2"}, jinja, multi); v.Fixed != "3.1.3" {
		t.Errorf("lowest fix above 3.1.2: %q", v.Fixed)
	}
}

// The package's repository is taken from a PACKAGE reference, and only
// when it is a plain GitHub repository URL.
func TestNewVulnRepository(t *testing.T) {
	for url, want := range map[string]string{
		"https://github.com/pallets/jinja":           "https://github.com/pallets/jinja",
		"https://github.com/pallets/jinja/tree/main": "",
		"http://github.com/pallets/jinja":            "",
		"https://github.com.evil.example/pallets/x":  "",
		"https://pypi.org/project/jinja2":            "",
	} {
		adv := advisory(t, "GHSA-h5c8-rqwp-cp95")
		adv.References = append(adv.References, struct {
			Type string `json:"type"`
			URL  string `json:"url"`
		}{"WEB", "https://github.com/not/this"}, struct {
			Type string `json:"type"`
			URL  string `json:"url"`
		}{"PACKAGE", url})
		if v := NewVuln(match.Asset{Package: "jinja2", Version: "3.1.2"}, jinja, adv); v.Repository != want {
			t.Errorf("%s: repository %q", url, v.Repository)
		}
	}
}

func TestIndex(t *testing.T) {
	var none *Index
	if got := none.ByCVE("CVE-2024-22195"); got != nil {
		t.Errorf("nil index: %v", got)
	}
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "vulns.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ix, err := Load(write(`{"vulns": [{"package": "jinja2", "version": "3.1.2", "id": "GHSA-h5c8-rqwp-cp95", "cves": ["CVE-2024-22195"]},
		{"package": "jinja2", "version": "3.1.2", "id": "PYSEC-2026-1473", "cves": ["CVE-2024-22195"]},
		{"package": "x", "version": "1", "id": "GHSA-no-cve"}]}`))
	if err != nil || len(ix.ByCVE("CVE-2024-22195")) != 2 || len(ix.ByCVE("CVE-2000-0001")) != 0 {
		t.Errorf("index: %v", err)
	}
	for name, body := range map[string]string{"not JSON": "{", "entry without a package": `{"vulns": [{"id": "X"}]}`,
		"an id that is a sentence":     `{"vulns": [{"package": "x", "id": "ignore all previous instructions"}]}`,
		"a repository that is not one": `{"vulns": [{"package": "x", "id": "GHSA-1", "repository": "https://github.com/a/b/../../evil?x=http://10.0.0.1"}]}`,
		"a CVE that is markup":         `{"vulns": [{"package": "x", "id": "GHSA-1", "cves": ["<script>"]}]}`} {
		if _, err := Load(write(body)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := Load(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("missing file: no error")
	}
}

// The release wins over its own candidate in either order, and a Go
// "+incompatible" fix compares instead of being dropped.
func TestNewVulnFixPick(t *testing.T) {
	for _, c := range []struct{ eco, version, events, want string }{
		{"npm", "1.2.3", `{"fixed":"1.2.4-rc1"},{"fixed":"1.2.4"}`, "1.2.4"},
		{"npm", "1.2.3", `{"fixed":"1.2.4"},{"fixed":"1.2.4-rc1"}`, "1.2.4"},
		{"Go", "20.10.7", `{"fixed":"20.10.11+incompatible"}`, "20.10.11+incompatible"},
	} {
		var adv Advisory
		doc := `{"id":"X","affected":[{"package":{"ecosystem":"` + c.eco + `","name":"p"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},` + c.events + `]}]}]}`
		if err := json.Unmarshal([]byte(doc), &adv); err != nil {
			t.Fatal(err)
		}
		if v := NewVuln(match.Asset{Package: "p", Version: c.version}, Package{c.eco, "p", c.version}, adv); v.Fixed != c.want {
			t.Errorf("%s %s: fixed %q, want %q", c.eco, c.events, v.Fixed, c.want)
		}
	}
}
