// list, get, index and detail handlers.
// parseFilter validates priority, status, since and limit; a bad CVE ID is a 400.
// writeJSON and writeError keep response shapes uniform.

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"cvetriage/internal/cve"
	"cvetriage/internal/store"
)

// list serves GET /api/cves?priority=&status=&since=&limit=.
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
		title  string
		filter store.Filter
	}{
		{"P1: patch now", store.Filter{Priority: "P1", Limit: columnLimit}},
		{"P2: patch this cycle", store.Filter{Priority: "P2", Status: "published", Limit: columnLimit}},
		{"Needs review", store.Filter{Status: "review", Limit: columnLimit}},
	}
	board := make([]column, 0, len(columns))
	for _, c := range columns {
		rows, err := s.store.List(r.Context(), c.filter)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		full := len(rows) == c.filter.Limit
		if c.filter.Priority == "" {
			// shortcut: P1 rows are dropped after the query, so the review column can show fewer
			// than columnLimit while more reviews exist (still marked +); filter in SQL if that bites.
			rows = slices.DeleteFunc(rows, func(r store.Summary) bool { return r.Priority == "P1" })
		}
		board = append(board, column{Title: c.title, Rows: rows, Full: full})
	}
	s.render(w, http.StatusOK, "index.html", board)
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
	s.render(w, http.StatusOK, "detail.html", map[string]any{
		"Summary": d.Summary,
		"Result":  res,
		"History": history,
		"Links":   httpsLinks(res.Sources),
	})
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
// never reach a client. A page gets an HTML error that keeps refreshing, so
// an open board recovers by itself once the database is back.
func (s *server) fail(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Error("request failed", "path", r.URL.Path, "err", err)
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.render(w, http.StatusInternalServerError, "error.html", nil)
}

func (s *server) render(w http.ResponseWriter, status int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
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
