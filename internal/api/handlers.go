// list, get, index, detail and decide handlers.
// parseFilter validates priority, status, since, before and limit; a bad CVE ID is a 400.
// writeJSON and writeError keep response shapes uniform.

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"cvetriage/internal/cve"
	"cvetriage/internal/store"
)

// list serves GET /api/cves?priority=&status=&since=&before=&limit=, newest
// first; before=<the last row's updated_at>,<its cve_id> gives the next page.
func (s *server) list(w http.ResponseWriter, r *http.Request) {
	f, err := parseFilter(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rows, err := s.store.List(r.Context(), f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cves": rows})
}

// get serves GET /api/cves/{id}: the full result plus its history.
func (s *server) get(w http.ResponseWriter, r *http.Request) {
	d, history, ok := s.load(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cve": d, "history": history})
}

// column is one list on the board.
type column struct {
	Title string
	Link  string // the column's own page, when it has one
	Rows  []store.Summary
	// Full: the column holds as many rows as its filter allows, so there may be more.
	Full bool
}

// index serves the board: P1 and P2 columns and the review queue. The P1
// column holds every P1 whatever its status, so a P1 waiting for review or
// whose extraction failed is never hidden; the review queue leaves P1 out.
func (s *server) index(w http.ResponseWriter, r *http.Request) {
	// Rows per board column. shortcut: not measured, revisit if a column
	// fills; the JSON API returns up to store.MaxLimit.
	const columnLimit = 50
	columns := []struct {
		title, link string
		filter      store.Filter
	}{
		// Not "patch now": a card tagged with a status other than published is a P1 still in review.
		{"P1", "", store.Filter{Priority: "P1", Limit: columnLimit}},
		{"P2: patch this cycle", "", store.Filter{Priority: "P2", Status: "published", Limit: columnLimit}},
		{"Needs review", "/review", store.Filter{Status: "review", NotPriority: "P1", Limit: columnLimit}},
	}
	board := make([]column, 0, len(columns))
	for _, c := range columns {
		rows, err := s.store.List(r.Context(), c.filter)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		board = append(board, column{Title: c.title, Link: c.link, Rows: rows, Full: len(rows) == c.filter.Limit})
	}
	counts, err := s.store.Counts(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, "index.html", map[string]any{"Columns": board, "Counts": statusTable(counts)})
}

// countRow is one line of the board's status table; Label is the status as
// shown, Link is the status's own page.
type countRow struct {
	store.StatusCount
	Label, Link string
}

// statusTable puts every status in a fixed order, zero when none is stored,
// and appends a Total row.
func statusTable(counts []store.StatusCount) []countRow {
	byStatus := make(map[string]store.StatusCount, len(counts))
	for _, c := range counts {
		byStatus[c.Status] = c
	}
	rows := []countRow{
		{Label: "Published"}, // no page of its own: P1 and P2 are on the board, P3 and P4 have theirs
		{Label: "Needs review", Link: "/review"},
		{Label: "Extraction failed", Link: "/extraction-failed"},
		{Label: "Low value", Link: "/low-value"},
	}
	total := store.StatusCount{Status: "Total"}
	for i, st := range []cve.Status{cve.StatusPublished, cve.StatusReview, cve.StatusExtractionFailed, cve.StatusLowValue} {
		c := byStatus[string(st)]
		c.Status = string(st)
		rows[i].StatusCount = c
		total.P1 += c.P1
		total.P2 += c.P2
		total.P3 += c.P3
		total.P4 += c.P4
		total.Total += c.Total
	}
	return append(rows, countRow{StatusCount: total, Label: "Total"})
}

// listPage serves one filter as a page of its own, in the board's card style,
// up to store.MaxLimit rows.
func (s *server) listPage(title string, f store.Filter) http.HandlerFunc {
	f.Limit = store.MaxLimit
	return func(w http.ResponseWriter, r *http.Request) {
		rows, err := s.store.List(r.Context(), f)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		s.render(w, "list.html", column{Title: title, Rows: rows, Full: len(rows) == f.Limit})
	}
}

// detail serves the evidence view for one CVE.
func (s *server) detail(w http.ResponseWriter, r *http.Request) {
	d, history, ok := s.load(w, r)
	if !ok {
		return
	}
	var res cve.Result
	if err := json.Unmarshal(d.Payload, &res); err != nil {
		s.fail(w, r, fmt.Errorf("decode stored result for %s: %w", d.CVEID, err))
		return
	}
	s.render(w, "detail.html", map[string]any{
		"Summary": d.Summary,
		"Result":  res,
		"History": history,
		"Links":   httpsLinks(res.Sources),
	})
}

// decide serves POST /cve/{id}/decide: a reviewer sets the priority
// (priority=P1..P4, published) or ignores the CVE (priority=ignore: status
// low_value, priority kept). Only a CVE in review can be decided.
func (s *server) decide(w http.ResponseWriter, r *http.Request) {
	id := strings.ToUpper(r.PathValue("id"))
	if !cve.ValidID(id) {
		writeError(w, http.StatusBadRequest, "invalid CVE id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<10)
	choice := r.PostFormValue("priority")
	priority, status, reason := choice, string(cve.StatusPublished), "Reviewer set "+choice
	switch {
	case choice == "ignore":
		priority, status, reason = "", string(cve.StatusLowValue), "Reviewer ignored"
	case choice == "" || !validPriority[choice]:
		writeError(w, http.StatusBadRequest, "priority must be one of P1, P2, P3, P4 or ignore")
		return
	}
	err := s.store.Decide(r.Context(), id, priority, status, reason)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no CVE with that id is waiting for review")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, backTo(r), http.StatusSeeOther)
}

// backTo is the page the decision was made on, when it is one of ours that
// shows review cards, else /review. Only a fixed set of paths is accepted,
// so the Referer cannot redirect anywhere else.
func backTo(r *http.Request) string {
	u, err := url.Parse(r.Referer())
	if err != nil || u.Host != r.Host {
		return "/review"
	}
	if id, ok := strings.CutPrefix(u.Path, "/cve/"); ok && cve.ValidID(id) {
		return u.Path
	}
	if u.Path == "/" || u.Path == "/review" {
		return u.Path
	}
	return "/review"
}

// style serves the one stylesheet, so the pages need no inline CSS and the
// Content-Security-Policy can forbid it.
func (s *server) style(w http.ResponseWriter, r *http.Request) {
	http.ServeFileFS(w, r, web, "web/style.css")
}

// load validates the path's CVE ID and fetches the row and its history,
// writing the error response itself when something is wrong.
func (s *server) load(w http.ResponseWriter, r *http.Request) (store.Detail, []store.Change, bool) {
	id := strings.ToUpper(r.PathValue("id"))
	if !cve.ValidID(id) {
		writeError(w, http.StatusBadRequest, "invalid CVE id")
		return store.Detail{}, nil, false
	}
	d, err := s.store.Get(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not found")
		return store.Detail{}, nil, false
	}
	if err != nil {
		s.fail(w, r, err)
		return store.Detail{}, nil, false
	}
	history, err := s.store.History(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return store.Detail{}, nil, false
	}
	return d, history, true
}

// fail logs the real error and returns a generic one, so database details
// never reach a client.
func (s *server) fail(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Error("request failed", "path", r.URL.Path, "err", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}

func (s *server) render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.pages.ExecuteTemplate(w, name, data); err != nil {
		// Headers are already sent, so all that is left is to record it.
		s.log.Error("render failed", "template", name, "err", err)
	}
}

var (
	validPriority = map[string]bool{"": true, "P1": true, "P2": true, "P3": true, "P4": true}
	validStatus   = map[string]bool{"": true, "published": true, "review": true, "extraction_failed": true, "low_value": true}
)

// parseFilter turns query parameters into a Filter, rejecting anything that
// is not an expected value instead of passing it to the database.
func parseFilter(q url.Values) (store.Filter, error) {
	f := store.Filter{
		Priority: strings.ToUpper(q.Get("priority")),
		Status:   strings.ToLower(q.Get("status")),
		Limit:    store.MaxLimit,
	}
	if !validPriority[f.Priority] {
		return f, errors.New("priority must be one of P1, P2, P3, P4")
	}
	if !validStatus[f.Status] {
		return f, errors.New("status must be one of published, review, extraction_failed, low_value")
	}
	if v := q.Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return f, errors.New("since must be an RFC 3339 timestamp")
		}
		f.Since = t
	}
	if v := q.Get("before"); v != "" {
		ts, id, _ := strings.Cut(v, ",")
		t, err := time.Parse(time.RFC3339, ts)
		id = strings.ToUpper(id)
		if err != nil || !cve.ValidID(id) {
			return f, errors.New("before must be the last row's updated_at and cve_id, as <RFC 3339 timestamp>,<CVE id>")
		}
		f.Before, f.BeforeID = t, id
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return f, errors.New("limit must be a positive integer")
		}
		f.Limit = min(n, store.MaxLimit)
	}
	return f, nil
}

// httpsLinks keeps only https source URLs. Reference links come from the CVE
// feed, so anything else (javascript:, data:, plain http) is shown as text.
func httpsLinks(docs []cve.Document) []string {
	var out []string
	for _, d := range docs {
		if u, err := url.Parse(d.URL); err == nil && u.Scheme == "https" && u.Host != "" {
			out = append(out, u.String())
		}
	}
	return out
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) // the client went away; nothing to do
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
