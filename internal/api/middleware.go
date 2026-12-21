// securityHeaders: Content-Security-Policy, X-Content-Type-Options, Referrer-Policy, X-Frame-Options.
// sameOrigin: refuses a cross-site POST (CSRF).
// logRequests: one structured line per request, at Debug (Warn for a 5xx).
// recoverPanic: turns a panic into a 500 without leaking details.

package api

import (
	"log/slog"
	"net/http"
	"time"
)

// securityHeaders sets headers that limit what a page can do even if
// escaping were ever bypassed: no scripts at all, styles only from this
// origin, no framing and no content-type guessing.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin") // decide redirects back to the page it came from; other sites get nothing
		next.ServeHTTP(w, r)
	})
}

// sameOrigin refuses a request another site's page sent: the API has no
// login, so a form on any page the reviewer opens could otherwise decide a
// CVE. Browsers send Sec-Fetch-Site or Origin on a form POST; a client that
// sends neither (curl) is not a browser and so not a CSRF vector.
func sameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		site := r.Header.Get("Sec-Fetch-Site")
		origin := r.Header.Get("Origin")
		if (site != "" && site != "same-origin") || (origin != "" && origin != "http://"+r.Host && origin != "https://"+r.Host) {
			writeError(w, http.StatusForbidden, "cross-site request refused")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// statusWriter remembers the status code for the request log.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// logRequests writes one line per request, at Debug: the board refreshes
// every 60 s, so at Info an open tab alone would log 1,440 lines a day. A
// 5xx is logged at Warn. The query string is left out because it is user
// input and adds nothing the path and status do not.
func logRequests(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		start := time.Now()
		next.ServeHTTP(sw, r)
		level := slog.LevelDebug
		if sw.status >= http.StatusInternalServerError {
			level = slog.LevelWarn
		}
		log.Log(r.Context(), level, "request", "method", r.Method, "path", r.URL.Path, "status", sw.status,
			"duration_ms", time.Since(start).Milliseconds())
	})
}

// recoverPanic keeps one bad request from taking the server down and keeps
// the panic text out of the response.
func recoverPanic(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				log.Error("panic in handler", "path", r.URL.Path, "panic", v)
				writeError(w, http.StatusInternalServerError, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}
