// Reader interface (List, Get, History, Counts), Store (Reader plus Decide) and New, which registers routes and wraps the middleware.
// Routes: GET /api/cves, GET /api/cves/{id}, GET /, GET /review, /p3, /p4, /extraction-failed, /low-value, GET /cve/{id} and the embedded stylesheet.
// One route changes state: POST /cve/{id}/decide, a reviewer's call on a CVE in review, behind a same-origin check.

package api

import (
	"context"
	"embed"
	"html/template"
	"log/slog"
	"net/http"
	"time"

	"cvetriage/internal/store"
)

// Reader is what the API needs from storage. Declaring it here keeps the
// handlers testable with a fake and independent of Postgres.
type Reader interface {
	List(ctx context.Context, f store.Filter) ([]store.Summary, error)
	Get(ctx context.Context, id string) (store.Detail, error)
	History(ctx context.Context, id string) ([]store.Change, error)
	Counts(ctx context.Context) ([]store.StatusCount, error)
}

// Store is Reader plus the one write: a reviewer's decision on a CVE in
// review. priority "" keeps the current one; store.ErrNotFound when the CVE
// is unknown or no longer in review.
type Store interface {
	Reader
	Decide(ctx context.Context, id, priority, status, reason string) error
}

// requestTimeout bounds one request, database time included. It stays under
// ops.ListenAndServe's 30 s write timeout, so the timeout's error reaches
// the client. shortcut: not measured, revisit if pages time out on a
// healthy database.
const requestTimeout = 10 * time.Second

//go:embed web
var web embed.FS

type server struct {
	store Store
	log   *slog.Logger
	pages *template.Template
}

// New returns the API's HTTP handler.
func New(r Store, log *slog.Logger) http.Handler {
	s := &server{
		store: r,
		log:   log,
		// html/template escapes every value for the context it is printed
		// in. Model output and advisory quotes are attacker-influenced text,
		// so nothing on these pages is ever marked as trusted HTML.
		pages: template.Must(template.ParseFS(web, "web/*.html")),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/cves", s.list)
	mux.HandleFunc("GET /api/cves/{id}", s.get)
	mux.HandleFunc("GET /cve/{id}", s.detail)
	mux.Handle("POST /cve/{id}/decide", sameOrigin(http.HandlerFunc(s.decide)))
	mux.HandleFunc("GET /static/style.css", s.style)
	mux.HandleFunc("GET /{$}", s.index)
	// The review page uses the board column's filter; P3 and P4 are published
	// only, like P2, because P3 and P4 under review are already on /review.
	mux.HandleFunc("GET /review", s.listPage("Needs review", store.Filter{Status: "review", NotPriority: "P1"}))
	mux.HandleFunc("GET /p3", s.listPage("P3", store.Filter{Priority: "P3", Status: "published"}))
	mux.HandleFunc("GET /p4", s.listPage("P4", store.Filter{Priority: "P4", Status: "published"}))
	// Every priority: a P1 whose extraction failed is also in the board's P1 column.
	mux.HandleFunc("GET /extraction-failed", s.listPage("Extraction failed", store.Filter{Status: "extraction_failed"}))
	mux.HandleFunc("GET /low-value", s.listPage("Low value", store.Filter{Status: "low_value"}))
	// TimeoutHandler puts a deadline on each request's context, so a slow
	// query is cancelled and its database connection returned to the pool
	// even if the client keeps waiting.
	timed := http.TimeoutHandler(mux, requestTimeout, `{"error":"request timed out"}`)
	return recoverPanic(log, logRequests(log, securityHeaders(timed)))
}
