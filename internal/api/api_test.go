// Bad CVE ID gives 400; limit is capped at 200; unknown priority, status, since, before or limit rejected.
// A script tag inside a rationale or a quote is rendered escaped; a link that is not https is not rendered as a link. The detail page lists asset reach, name-only matches and the answer checks.
// Security headers are present on every response; every request reaches the store with a deadline; internal errors are not leaked; the request log line is Debug, Warn for a 5xx.
// The board marks a full column with "+", tags each card with its priority and links what it leaves out; the detail page says yes, no or unknown and explains each fix action.
// Every P1 is in the P1 column whatever its status, tagged with it, and the review column's query leaves P1 out. A card names the assets and fix version; the detail page shows KEV, CVSS and EPSS, and the rules' bounds when they decided.

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"cvetriage/internal/cve"
	"cvetriage/internal/store"
)

type fakeStore struct {
	filters  []store.Filter
	detail   store.Detail
	err      error
	deadline time.Duration // time left on the last request's context
	gets     int
	fill     bool                               // List returns as many rows as the filter allows
	list     func(store.Filter) []store.Summary // when set, List's rows per filter
	counts   []store.StatusCount
	decided  []string // Decide's arguments, "id priority status reason"
}

// Decide accepts only the detail row, and only while it is in review.
func (f *fakeStore) Decide(_ context.Context, id, priority, status, reason string) error {
	if id != f.detail.CVEID || f.detail.Status != "review" {
		return store.ErrNotFound
	}
	f.decided = append(f.decided, strings.Join([]string{id, priority, status, reason}, " "))
	return nil
}

func (f *fakeStore) Counts(context.Context) ([]store.StatusCount, error) {
	return f.counts, f.err
}

func (f *fakeStore) note(ctx context.Context) {
	if d, ok := ctx.Deadline(); ok {
		f.deadline = time.Until(d)
	}
}

func (f *fakeStore) List(ctx context.Context, fl store.Filter) ([]store.Summary, error) {
	f.note(ctx)
	f.filters = append(f.filters, fl)
	if f.list != nil {
		return f.list(fl), f.err
	}
	if f.fill {
		return slices.Repeat([]store.Summary{f.detail.Summary}, fl.Limit), f.err
	}
	return []store.Summary{f.detail.Summary}, f.err
}

func (f *fakeStore) Get(ctx context.Context, id string) (store.Detail, error) {
	f.note(ctx)
	f.gets++
	if f.err != nil {
		return store.Detail{}, f.err
	}
	if id != f.detail.CVEID {
		return store.Detail{}, store.ErrNotFound
	}
	return f.detail, nil
}

func (f *fakeStore) History(context.Context, string) ([]store.Change, error) {
	return []store.Change{{Priority: "P1", Status: "published", Reason: "<b>kev_added</b>", ChangedAt: time.Unix(0, 0)}}, nil
}

const script = `<script>alert(1)</script>`

// hostile is a stored result whose model- and feed-supplied text tries to
// inject markup.
func hostile() *fakeStore {
	res := cve.Result{
		CVEID:    "CVE-2026-10001",
		Decision: cve.Decision{Priority: cve.P1, Rationale: script + ` Patch "billing-api" now.`, DecidedBy: "model"},
		Extraction: cve.Extraction{Product: `Acme<img src=x onerror=alert(1)>`,
			Evidence: []cve.Evidence{{Field: "fixed_versions", Quote: `"><script>alert(2)</script>`, Source: "advisory"}}},
		Fix: &cve.Fix{File: "package.json", Package: "acme", From: "1.2.3", To: "1.2.4",
			Diff: "--- a/package.json\n-    \"acme\": \"1.2.3\"<script>alert(5)</script>\n"},
		Sources: []cve.Document{
			{URL: "https://acme.example/advisory?id=1"},
			{URL: "javascript:alert(3)"},
			{URL: "http://plain.example/advisory"},
			{URL: "data:text/html,<script>alert(4)</script>"},
		},
	}
	payload, _ := json.Marshal(res)
	return &fakeStore{detail: store.Detail{
		Summary: store.Summary{CVEID: res.CVEID, Priority: "P1", Status: "published", Rationale: res.Decision.Rationale, Product: res.Extraction.Product, KEV: true},
		Payload: payload,
	}}
}

func get(t *testing.T, s *fakeStore, target string) (*http.Response, string) {
	t.Helper()
	w := httptest.NewRecorder()
	New(s, slog.New(slog.NewTextHandler(io.Discard, nil))).ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
	return w.Result(), w.Body.String()
}

func TestBadRequests(t *testing.T) {
	s := hostile()
	for _, target := range []string{
		"/api/cves/CVE-26-1",
		"/api/cves/1%20OR%201=1",
		"/api/cves/CVE-2026-10001%27--",
		"/cve/..%2f..%2fetc",
		"/cve/<script>",
		"/api/cves?priority=P9",
		"/api/cves?priority=P1%27%20OR%20%271%27=%271",
		"/api/cves?status=done",
		"/api/cves?limit=0",
		"/api/cves?limit=-5",
		"/api/cves?limit=ten",
		"/api/cves?since=yesterday",
		"/api/cves?before=yesterday",
		"/api/cves?before=2026-12-01T00:00:00Z",
		"/api/cves?before=2026-12-01T00:00:00Z,CVE-26-1",
		"/api/cves?before=,CVE-2026-10001",
	} {
		resp, body := get(t, s, target)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400 (%s)", target, resp.StatusCode, body)
		}
	}
	if len(s.filters) != 0 || s.gets != 0 {
		t.Errorf("a rejected request reached the store: %d lists, %d gets", len(s.filters), s.gets)
	}
	if resp, _ := get(t, s, "/api/cves/CVE-2026-99999"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown CVE: status %d", resp.StatusCode)
	}
	if resp, _ := get(t, s, "/api/cves/cve-2026-10001"); resp.StatusCode != http.StatusOK {
		t.Errorf("lower-case id: status %d", resp.StatusCode)
	}
	// Nothing but GET is routed here; the one write is POST /cve/{id}/decide.
	w := httptest.NewRecorder()
	New(s, slog.New(slog.NewTextHandler(io.Discard, nil))).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/cves", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: status %d", w.Code)
	}
}

func TestListFilter(t *testing.T) {
	for target, want := range map[string]store.Filter{
		"/api/cves":                            {Limit: store.MaxLimit},
		"/api/cves?limit=100000":               {Limit: store.MaxLimit},
		"/api/cves?limit=7":                    {Limit: 7},
		"/api/cves?priority=p1&status=REVIEW":  {Priority: "P1", Status: "review", Limit: store.MaxLimit},
		"/api/cves?since=2026-12-01T00:00:00Z": {Since: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Limit: store.MaxLimit},
		"/api/cves?before=2026-12-01T00:00:00.123456Z,cve-2026-10001": {Before: time.Date(2026, 12, 1, 0, 0, 0, 123456000, time.UTC), BeforeID: "CVE-2026-10001", Limit: store.MaxLimit},
	} {
		s := hostile()
		resp, body := get(t, s, target)
		if resp.StatusCode != http.StatusOK || len(s.filters) != 1 || !s.filters[0].Since.Equal(want.Since) || !s.filters[0].Before.Equal(want.Before) {
			t.Errorf("%s: status %d, filters %+v (%s)", target, resp.StatusCode, s.filters, body)
			continue
		}
		got := s.filters[0]
		got.Since, got.Before = want.Since, want.Before
		if got != want {
			t.Errorf("%s: filter %+v, want %+v", target, got, want)
		}
	}
}

func TestPagesEscapeUntrustedText(t *testing.T) {
	for _, target := range []string{"/", "/cve/CVE-2026-10001"} {
		resp, body := get(t, hostile(), target)
		if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
			t.Fatalf("%s: status %d, type %s", target, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		for _, raw := range []string{"<script", "<img", "<b>kev_added"} {
			if strings.Contains(body, raw) {
				t.Errorf("%s: page contains unescaped %q", target, raw)
			}
		}
		if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
			t.Errorf("%s: the rationale is not shown escaped", target)
		}
	}

	_, body := get(t, hostile(), "/cve/CVE-2026-10001")
	if !strings.Contains(body, `<a href="https://acme.example/advisory?id=1" rel="noopener noreferrer">`) {
		t.Error("the https source is not linked")
	}
	if n := strings.Count(body, "<a href="); n != 7 { // the six nav links and the one https source
		t.Errorf("%d links on the page, want 5", n)
	}
	if !strings.Contains(body, "<pre>--- a/package.json") || !strings.Contains(body, "&lt;script&gt;alert(5)&lt;/script&gt;") {
		t.Error("the proposed diff is not shown escaped in a <pre>")
	}
	for _, bad := range []string{"javascript:", "data:text", "http://plain.example"} {
		if strings.Contains(body, bad) {
			t.Errorf("page contains a %s link", bad)
		}
	}

	// The JSON API returns the text as data, with the JSON content type.
	resp, body := get(t, hostile(), "/api/cves/CVE-2026-10001")
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("JSON content type = %q", ct)
	}
	var out struct {
		CVE struct {
			Result cve.Result `json:"result"`
		} `json:"cve"`
		History []store.Change `json:"history"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil || !strings.HasPrefix(out.CVE.Result.Decision.Rationale, script) || len(out.History) != 1 {
		t.Errorf("JSON detail: %v\n%s", err, body)
	}
}

func TestSecurityHeadersAndDeadline(t *testing.T) {
	for target, status := range map[string]int{
		"/": 200, "/cve/CVE-2026-10001": 200, "/api/cves": 200, "/api/cves/CVE-2026-10001": 200,
		"/static/style.css": 200, "/api/cves/bad": 400, "/nope": 404,
	} {
		s := hostile()
		resp, _ := get(t, s, target)
		if resp.StatusCode != status {
			t.Errorf("%s: status %d, want %d", target, resp.StatusCode, status)
		}
		h := resp.Header
		csp := h.Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe") {
			t.Errorf("%s: Content-Security-Policy = %q", target, csp)
		}
		if h.Get("X-Content-Type-Options") != "nosniff" || h.Get("X-Frame-Options") != "DENY" || h.Get("Referrer-Policy") != "same-origin" {
			t.Errorf("%s: headers %v", target, h)
		}
		if status == 200 && target != "/static/style.css" && (s.deadline <= 0 || s.deadline > requestTimeout) {
			t.Errorf("%s: the store was called with %v left on the deadline, want within %v", target, s.deadline, requestTimeout)
		}
	}
	// The pages obey their own policy: no inline script or style.
	_, body := get(t, hostile(), "/")
	if strings.Contains(body, "<style") || strings.Contains(body, "style=") || strings.Contains(body, "<script") {
		t.Error("the board has inline script or style, which the policy forbids")
	}
}

func TestInternalErrorsAreNotLeaked(t *testing.T) {
	s := hostile()
	s.err = errors.New(`pq: password authentication failed for user "api_ro" at 10.0.0.7:5432`)
	for _, target := range []string{"/", "/api/cves", "/api/cves/CVE-2026-10001", "/cve/CVE-2026-10001"} {
		resp, body := get(t, s, target)
		if resp.StatusCode != http.StatusInternalServerError || strings.Contains(body, "api_ro") || strings.Contains(body, "10.0.0.7") {
			t.Errorf("%s: status %d, body %s", target, resp.StatusCode, body)
		}
	}
	// A panic in a handler is a 500, not a dropped connection.
	w := httptest.NewRecorder()
	New(nil, slog.New(slog.NewTextHandler(io.Discard, nil))).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/cves", nil))
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "nil pointer") {
		t.Errorf("panic: status %d, body %s", w.Code, w.Body.String())
	}
}

// The detail page shows each asset's reachability and name-only match, and
// the checks single mode ran on the model's answer.
func TestDetailShowsAssetReachAndNameOnly(t *testing.T) {
	res := cve.Result{
		CVEID:    "CVE-2026-10001",
		Decision: cve.Decision{Priority: cve.P2, DecidedBy: "rules"},
		Match: cve.Match{Assets: []cve.AssetHit{
			{Name: "svc", Version: "0.3.5", Affected: cve.Yes, Reachable: cve.No, ReachNote: "no call path found"},
			{Name: "server", Version: "1.0.0", Affected: cve.Unknown, NameOnly: true},
		}},
		Guards: []cve.Guard{
			{Name: "schema", Outcome: "pass"},
			{Name: "evidence", Outcome: "cleaned", Detail: "rejected: fixed_versions"},
		},
	}
	payload, _ := json.Marshal(res)
	s := &fakeStore{detail: store.Detail{Summary: store.Summary{CVEID: res.CVEID, Priority: "P2", Status: "published"}, Payload: payload}}
	_, body := get(t, s, "/cve/CVE-2026-10001")
	for _, want := range []string{
		"svc at 0.3.5: affected yes, vulnerable code reachable no (no call path found)",
		"server at 1.0.0: affected unknown (matched on the package name alone)",
		"Checks on the answer: schema pass; evidence cleaned (rejected: fixed_versions)",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
}

// Every pull request opened for a fix is a link on the page, the per-asset
// ones included, and one that failed says why instead of looking like a dry
// run.
func TestDetailShowsPullRequests(t *testing.T) {
	s := hostile()
	var res cve.Result
	if err := json.Unmarshal(s.detail.Payload, &res); err != nil {
		t.Fatal(err)
	}
	res.Fix.PullRequest = "https://github.example/acme/web/pull/1"
	res.Remediation = &cve.Remediation{Action: cve.ActionBump, From: "1.2.3", To: "1.2.4", Assets: []cve.AssetFix{
		{Asset: "search", PullRequest: "https://github.example/acme/search/pull/2"},
		{Asset: "billing", PullRequestError: "fix: PUT /repos/acme/billing/contents/go.mod: status 403" + script},
		{Asset: "evil", PullRequest: "javascript:alert(6)"},
	}}
	s.detail.Payload, _ = json.Marshal(res)
	_, body := get(t, s, "/cve/CVE-2026-10001")
	for _, want := range []string{
		`<a href="https://github.example/acme/web/pull/1" rel="noopener noreferrer">`,
		`<a href="https://github.example/acme/search/pull/2" rel="noopener noreferrer">`,
		"Pull request not opened: fix: PUT /repos/acme/billing/contents/go.mod: status 403&lt;script&gt;",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %s", want)
		}
	}
	if strings.Contains(body, `href="javascript:`) {
		t.Error("a javascript: pull request URL is linked")
	}
}

func TestBoardExplainsItself(t *testing.T) {
	s := hostile()
	s.detail.Priority, s.detail.Status = "P2", "review"
	_, body := get(t, s, "/")
	if strings.Contains(body, "+</span>") {
		t.Error("a column with room left is marked full")
	}
	for _, want := range []string{
		`<span class="count">1</span>`,
		`<span class="tag P2">P2</span>`, // a review card shows its priority
		`<a href="/api/cves?priority=P3">`,
		`<a href="/api/cves?priority=P4">`,
		`<a href="/api/cves?status=extraction_failed">`,
		`<a href="/api/cves?status=low_value">`,
		"fixed checks, not a score",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("board lacks %s", want)
		}
	}

	s.fill = true
	_, body = get(t, s, "/")
	if want := fmt.Sprintf(`<span class="count">%d+</span>`, s.filters[len(s.filters)-1].Limit); !strings.Contains(body, want) {
		t.Errorf("a full column is not marked %s", want)
	}
}

func TestBoardCountsEveryStatus(t *testing.T) {
	s := hostile()
	s.counts = []store.StatusCount{
		{Status: "published", P1: 3, P3: 200, Total: 203},
		{Status: "review", P2: 1, P4: 300, Total: 301},
	}
	_, body := get(t, s, "/")
	for _, want := range []string{
		`<td>Published</td><td>3</td><td class="zero">0</td><td>200</td><td class="zero">0</td><td>203</td>`,
		`<td><a href="/review">Needs review</a></td><td class="zero">0</td><td>1</td><td class="zero">0</td><td>300</td><td>301</td>`,
		// A status with no rows still gets its row and link.
		`<td><a href="/extraction-failed">Extraction failed</a></td><td class="zero">0</td><td class="zero">0</td><td class="zero">0</td><td class="zero">0</td><td class="zero">0</td>`,
		`<td><a href="/low-value">Low value</a></td>`,
		"<td>Total</td><td>3</td><td>1</td><td>200</td><td>300</td><td>504</td>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("board lacks %s", want)
		}
	}
}

func TestDetailExplainsTheVerdict(t *testing.T) {
	s := hostile()
	var res cve.Result
	if err := json.Unmarshal(s.detail.Payload, &res); err != nil {
		t.Fatal(err)
	}
	for action, line := range map[cve.Action]string{
		cve.ActionBump:        "Raise the package version",
		cve.ActionUpgrade:     "Upgrade to the fixed version by hand",
		cve.ActionCodeChanges: "moving to it is a breaking change",
		cve.ActionMitigate:    "apply the advisory's workaround",
	} {
		res.Remediation = &cve.Remediation{Action: action}
		s.detail.Payload, _ = json.Marshal(res)
		_, body := get(t, s, "/cve/CVE-2026-10001")
		if !strings.Contains(body, line) {
			t.Errorf("%s: page lacks %q", action, line)
		}
		if !strings.Contains(body, "In inventory: no · affected: unknown · precondition met: unknown") {
			t.Errorf("%s: an empty match is not shown as no and unknown", action)
		}
	}
}

// A P1 waiting for review or whose extraction failed is in the P1 column,
// tagged with its status, and the review column leaves P1 out, so a review
// P1 cannot sink under newer P2-P4 reviews.
func TestBoardShowsEveryP1(t *testing.T) {
	p1Review := store.Summary{CVEID: "CVE-2026-10011", Priority: "P1", Status: "review"}
	p1Failed := store.Summary{CVEID: "CVE-2026-10012", Priority: "P1", Status: "extraction_failed", Assets: []string{"billing", "edge"}, FixTo: "1.2.4"}
	p2Review := store.Summary{CVEID: "CVE-2026-10013", Priority: "P2", Status: "review"}
	s := &fakeStore{list: func(f store.Filter) []store.Summary {
		switch {
		case f.Priority == "P1" && f.Status == "":
			return []store.Summary{p1Review, p1Failed}
		case f.Status == "review" && f.NotPriority == "P1" && f.Priority == "":
			return []store.Summary{p2Review}
		case f.Status == "review":
			return []store.Summary{p1Review, p2Review}
		}
		return nil
	}}
	_, body := get(t, s, "/")
	sections := strings.Split(body, "<section>")
	if len(sections) != 4 {
		t.Fatalf("%d columns, want 3", len(sections)-1)
	}
	p1, review := sections[1], sections[3]
	for _, want := range []string{
		`<h2>P1 <span class="count">2</span></h2>`,
		`CVE-2026-10011</a> <span class="tag P1">P1</span> <span class="tag review">review</span>`,
		`CVE-2026-10012</a> <span class="tag P1">P1</span> <span class="tag extraction_failed">extraction_failed</span>`,
		"Assets: billing, edge · fix version 1.2.4",
	} {
		if !strings.Contains(p1, want) {
			t.Errorf("P1 column lacks %s", want)
		}
	}
	if strings.Contains(review, "CVE-2026-10011") || !strings.Contains(review, `<a href="/review">Needs review</a> <span class="count">1</span>`) || !strings.Contains(review, "CVE-2026-10013") {
		t.Errorf("review column should hold the P2 only:\n%s", review)
	}
	// The query leaves P1 out, so the column fills its 50 with real review rows.
	if want := (store.Filter{Status: "review", NotPriority: "P1", Limit: 50}); !slices.Contains(s.filters, want) {
		t.Errorf("no review query %+v in %+v", want, s.filters)
	}
}

// The detail page shows KEV, CVSS and EPSS, and the rules' bounds only when the rules decided.
func TestDetailShowsSignals(t *testing.T) {
	s := hostile()
	var res cve.Result
	_ = json.Unmarshal(s.detail.Payload, &res)
	res.Signals = cve.Signals{CVSSScore: 9.8, CVSSVersion: "3.1", EPSS: 0.42}
	s.detail.Payload, _ = json.Marshal(res)
	if _, body := get(t, s, "/cve/CVE-2026-10001"); !strings.Contains(body, `exploited</span></h1>`) || !strings.Contains(body, "On CISA's known-exploited list · CVSS 9.8 (3.1) · EPSS 0.42") || strings.Contains(body, "Rules bound") {
		t.Errorf("signals missing or bounds shown for a model decision:\n%s", body)
	}
	res.Signals = cve.Signals{CVSSScore: 9.8}
	s.detail.Payload, _ = json.Marshal(res)
	if _, body := get(t, s, "/cve/CVE-2026-10001"); !strings.Contains(body, "CVSS 9.8 · EPSS none") {
		t.Errorf("a score with no version must print no brackets:\n%s", body)
	}
	res.Signals, res.Decision.DecidedBy = cve.Signals{}, "rules"
	s.detail.Payload, _ = json.Marshal(res)
	if _, body := get(t, s, "/cve/CVE-2026-10001"); !strings.Contains(body, "CVSS not stated · EPSS none") || !strings.Contains(body, "otherwise a P1 needs a call path") {
		t.Errorf("missing signals or the rules' bounds:\n%s", body)
	}
}

// The board polls every 5 s, so a normal request must stay out of an Info
// log; a 5xx must show at Warn.
func TestRequestLogLevel(t *testing.T) {
	var buf strings.Builder
	h := logRequests(slog.New(slog.NewTextHandler(&buf, nil)), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	for _, target := range []string{"/", "/fail"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, target, nil))
	}
	if out := buf.String(); strings.Count(out, "\n") != 1 || !strings.Contains(out, "level=WARN") || !strings.Contains(out, "path=/fail status=503") {
		t.Errorf("want one Warn line for the 503 and none for the 200, got:\n%s", out)
	}
}

// The list pages show their filter's CVEs as linked cards, say when there may
// be more, and every page carries the nav.
func TestListPages(t *testing.T) {
	rows := map[store.Filter]store.Summary{
		{Status: "review", NotPriority: "P1", Limit: store.MaxLimit}: {CVEID: "CVE-2026-20001", Priority: "P2", Status: "review"},
		{Priority: "P3", Status: "published", Limit: store.MaxLimit}: {CVEID: "CVE-2026-20003", Priority: "P3", Status: "published"},
		{Priority: "P4", Status: "published", Limit: store.MaxLimit}: {CVEID: "CVE-2026-20004", Priority: "P4", Status: "published"},
		{Status: "extraction_failed", Limit: store.MaxLimit}:         {CVEID: "CVE-2026-20005", Priority: "P2", Status: "extraction_failed"},
		{Status: "low_value", Limit: store.MaxLimit}:                 {CVEID: "CVE-2026-20006", Priority: "P4", Status: "low_value"},
	}
	s := &fakeStore{list: func(f store.Filter) []store.Summary {
		if r, ok := rows[f]; ok {
			return []store.Summary{r}
		}
		return nil
	}}
	for path, want := range map[string]string{"/review": "CVE-2026-20001", "/p3": "CVE-2026-20003", "/p4": "CVE-2026-20004", "/extraction-failed": "CVE-2026-20005", "/low-value": "CVE-2026-20006"} {
		resp, body := get(t, s, path)
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, `<a href="/cve/`+want+`">`) || !strings.Contains(body, `<span class="count">1</span></h1>`) {
			t.Errorf("%s: status %d, lacks %s:\n%s", path, resp.StatusCode, want, body)
		}
		for _, other := range rows {
			if other.CVEID != want && strings.Contains(body, other.CVEID) {
				t.Errorf("%s shows %s", path, other.CVEID)
			}
		}
		if strings.Contains(body, "there may be more") {
			t.Errorf("%s: a short list says there may be more", path)
		}
	}

	if _, body := get(t, &fakeStore{list: func(store.Filter) []store.Summary { return nil }}, "/p4"); !strings.Contains(body, "No CVEs on this list right now.") {
		t.Errorf("empty list has no empty message:\n%s", body)
	}
	if _, body := get(t, &fakeStore{fill: true}, "/p3"); !strings.Contains(body, fmt.Sprintf(`<span class="count">%d+</span></h1>`, store.MaxLimit)) || !strings.Contains(body, "there may be more") {
		t.Error("a full list page is not marked full")
	}

	nav := `<a href="/review"%s>Needs review</a><a href="/p3">P3</a><a href="/p4">P4</a><a href="/extraction-failed">Extraction failed</a><a href="/low-value">Low value</a></nav>`
	for path, cur := range map[string]string{"/": "", "/review": ` aria-current="page"`, "/cve/CVE-2026-10001": ""} {
		if _, body := get(t, hostile(), path); !strings.Contains(body, fmt.Sprintf(nav, cur)) {
			t.Errorf("%s lacks the nav", path)
		}
	}
	if _, body := get(t, hostile(), "/"); !strings.Contains(body, `<a href="/" aria-current="page">Board</a>`) {
		t.Error("the board does not mark its own tab")
	}
}

// post sends a decide form with the given headers.
func post(s *fakeStore, target, form string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	New(s, slog.New(slog.NewTextHandler(io.Discard, nil))).ServeHTTP(w, r)
	return w
}

func TestDecide(t *testing.T) {
	inReview := func() *fakeStore {
		s := hostile()
		s.detail.Status = "review"
		return s
	}
	same := map[string]string{"Origin": "http://example.com", "Sec-Fetch-Site": "same-origin", "Referer": "http://example.com/"}
	s := inReview()
	w := post(s, "/cve/cve-2026-10001/decide", "priority=P3", same)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Errorf("decide P3: %d to %q, want 303 to /", w.Code, w.Header().Get("Location"))
	}
	w = post(s, "/cve/CVE-2026-10001/decide", "priority=ignore", map[string]string{"Referer": "https://evil.example/review"})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/review" {
		t.Errorf("ignore: %d to %q, want 303 to /review", w.Code, w.Header().Get("Location"))
	}
	if got := strings.Join(s.decided, "; "); got != "CVE-2026-10001 P3 published Reviewer set P3; CVE-2026-10001  low_value Reviewer ignored" {
		t.Errorf("store got %q", got)
	}
	for _, c := range []struct {
		target, form string
		headers      map[string]string
		code         int
	}{
		{"/cve/CVE-2026-10001/decide", "priority=P9", same, http.StatusBadRequest},
		{"/cve/CVE-2026-10001/decide", "", same, http.StatusBadRequest},
		{"/cve/CVE-26-1/decide", "priority=P1", same, http.StatusBadRequest},
		{"/cve/CVE-2026-99999/decide", "priority=P1", same, http.StatusNotFound},
		{"/cve/CVE-2026-10001/decide", "priority=P1", map[string]string{"Origin": "http://evil.example"}, http.StatusForbidden},
		{"/cve/CVE-2026-10001/decide", "priority=P1", map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
	} {
		s := inReview()
		if w := post(s, c.target, c.form, c.headers); w.Code != c.code || len(s.decided) != 0 {
			t.Errorf("%s %q %v: status %d, store calls %v; want %d and none", c.target, c.form, c.headers, w.Code, s.decided, c.code)
		}
	}
	// A CVE no longer in review cannot be decided.
	if w := post(hostile(), "/cve/CVE-2026-10001/decide", "priority=P1", same); w.Code != http.StatusNotFound {
		t.Errorf("published CVE: status %d, want 404", w.Code)
	}
	// The form is on review cards and the review detail page only.
	for _, target := range []string{"/", "/review", "/cve/CVE-2026-10001"} {
		if _, body := get(t, inReview(), target); !strings.Contains(body, `action="/cve/CVE-2026-10001/decide"`) || !strings.Contains(body, `value="ignore"`) {
			t.Errorf("%s: no decide form on a review card", target)
		}
		if _, body := get(t, hostile(), target); strings.Contains(body, "/decide") {
			t.Errorf("%s: decide form on a published card", target)
		}
	}
}
