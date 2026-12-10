// Tests for the operational endpoints.
// /healthz answers while the process lives; /readyz follows the injected check.
// Get fails on a non-200 answer and on a port nothing listens on.

package ops

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

func TestHealthzAndReadyz(t *testing.T) {
	var down error
	h := Handler(prometheus.NewRegistry(), func(context.Context) error { return down }, false)
	code := func(path string) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w.Code
	}
	if code("/healthz") != 200 || code("/readyz") != 200 {
		t.Fatal("healthy process with passing check must answer 200 on both")
	}
	down = errors.New("database: refused")
	if code("/healthz") != 200 {
		t.Error("/healthz must not depend on dependencies")
	}
	if code("/readyz") != 503 {
		t.Error("/readyz must be 503 when the check fails")
	}
	if code("/debug/pprof/") != 404 {
		t.Error("profiler must be off unless enabled")
	}
}

func TestGet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ok" {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	addr := srv.Listener.Addr().String()
	if err := Get(context.Background(), addr, "/ok"); err != nil {
		t.Errorf("200 answer: %v", err)
	}
	if err := Get(context.Background(), addr, "/bad"); err == nil {
		t.Error("non-200 answer must fail")
	}
	srv.Close()
	if err := Get(context.Background(), addr, "/ok"); err == nil {
		t.Error("closed port must fail")
	}
}
