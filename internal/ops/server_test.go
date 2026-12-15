// Tests for the operational endpoints.
// /healthz answers while the process lives; /readyz follows the injected check.
// Get fails on a non-200 answer and on a port nothing listens on.
// The healthcheck timeouts nest: readyz < Probe < compose's healthcheck.

package ops

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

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

// TestHealthcheckTimeoutChain guards readyTimeout < probeTimeout < the
// timeout of every compose healthcheck that runs a binary's Probe. A silent
// edit to one of them makes healthchecks flap or report nothing useful.
func TestHealthcheckTimeoutChain(t *testing.T) {
	if readyTimeout >= probeTimeout {
		t.Errorf("readyTimeout %v must be under probeTimeout %v", readyTimeout, probeTimeout)
	}
	b, err := os.ReadFile("../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	probes := 0
	for i, line := range lines {
		if !strings.Contains(line, `"healthcheck"`) {
			continue
		}
		probes++
		// The block's timeout follows its test line, before the next key at
		// the healthcheck's own indent.
		var timeout time.Duration
		for _, next := range lines[i+1:] {
			v, found := strings.CutPrefix(strings.TrimSpace(next), "timeout:")
			if found {
				if timeout, err = time.ParseDuration(strings.TrimSpace(v)); err != nil {
					t.Fatalf("docker-compose.yml:%d: %v", i+1, err)
				}
				break
			}
			if strings.HasSuffix(strings.TrimSpace(next), ":") {
				break
			}
		}
		if probeTimeout >= timeout {
			t.Errorf("docker-compose.yml:%d: healthcheck timeout %v must be above probeTimeout %v", i+1, timeout, probeTimeout)
		}
	}
	if probes == 0 {
		t.Fatal("no compose healthcheck runs a binary's Probe; the chain is unchecked")
	}
}
