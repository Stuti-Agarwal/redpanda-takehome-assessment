// Bad CVE ID gives 400; limit is capped at 200; unknown priority, status, since or limit rejected.
// A script tag inside a rationale or a quote is rendered escaped; a link that is not https is not rendered as a link. The detail page lists asset reach, name-only matches and the answer checks.
// Security headers are present on every response; every request reaches the store with a deadline; internal errors are not leaked.

package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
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
}

func (f *fakeStore) note(ctx context.Context) {
	if d, ok := ctx.Deadline(); ok {
		f.deadline = time.Until(d)
	}
}

func (f *fakeStore) List(ctx context.Context, fl store.Filter) ([]store.Summary, error) {
	f.note(ctx)
	f.filters = append(f.filters, fl)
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
	// Read-only: nothing but GET is routed.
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
	} {
		s := hostile()
		resp, body := get(t, s, target)
		if resp.StatusCode != http.StatusOK || len(s.filters) != 1 || !s.filters[0].Since.Equal(want.Since) {
			t.Errorf("%s: status %d, filters %+v (%s)", target, resp.StatusCode, s.filters, body)
			continue
		}
		got := s.filters[0]
		got.Since = want.Since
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
	if n := strings.Count(body, "<a href="); n != 2 { // the board link and the one https source
		t.Errorf("%d links on the page, want 2", n)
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
		if h.Get("X-Content-Type-Options") != "nosniff" || h.Get("X-Frame-Options") != "DENY" || h.Get("Referrer-Policy") != "no-referrer" {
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
