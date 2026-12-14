// Serve: small HTTP server exposing /healthz, /readyz and /metrics, plus Go's profiler when PPROF_ENABLED is set.
// Readiness calls an injected check (broker reachable, model ping, database ping).
// Stops cleanly when the context is cancelled.

package ops

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/pprof"
	"runtime"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// The healthcheck chain: readyTimeout < probeTimeout < the compose
// healthcheck's timeout (TestHealthcheckTimeoutChain), so each layer
// reports its own error before the layer above gives up.
const (
	// The 1 s under probeTimeout covers a loopback round trip, so a slow
	// dependency reaches the healthcheck as a 503 that names it, not as a
	// client timeout that names nothing.
	readyTimeout = 3 * time.Second
	// Under the compose healthcheck's 5 s timeout, so the probe reports its
	// own error before Docker kills it.
	probeTimeout = 4 * time.Second
)

// Handler returns the operational endpoints. /healthz says the process is
// alive; /readyz says its dependencies answer, so an orchestrator can hold
// traffic or restarts until they do.
//
// profile adds Go's profiler under /debug/pprof/ (CPU, heap, goroutine,
// block, mutex). It is off by default and only ever on this internal port:
// profiles reveal internals and a CPU profile costs CPU, so it must never
// be reachable from the public API.
func Handler(reg prometheus.Gatherer, ready func(context.Context) error, profile bool) http.Handler {
	mux := http.NewServeMux()
	if profile {
		// Sample about one blocking event per millisecond blocked and one
		// in a hundred mutex contentions: enough to see, cheap to leave on.
		runtime.SetBlockProfileRate(1_000_000)
		runtime.SetMutexProfileFraction(100)
		mux.HandleFunc("GET /debug/pprof/", pprof.Index) // also serves heap, goroutine, block, mutex
		mux.HandleFunc("GET /debug/pprof/profile", pprof.Profile)
		mux.HandleFunc("GET /debug/pprof/trace", pprof.Trace)
		mux.HandleFunc("GET /debug/pprof/symbol", pprof.Symbol)
		mux.HandleFunc("GET /debug/pprof/cmdline", pprof.Cmdline)
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), readyTimeout)
		defer cancel()
		if err := ready(ctx); err != nil {
			// The reason goes to the caller, who is an operator on the
			// internal ops port, never an end user.
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	return mux
}

// ListenAndServe runs h on addr until ctx is cancelled, then gives in-flight
// requests a few seconds to finish. It is used for both the ops port and the
// public API so every server gets the same timeouts and shutdown.
func ListenAndServe(ctx context.Context, addr string, h http.Handler) error {
	const (
		// shortcut: every route is a GET with no body, and these three are
		// not measured; revisit if a route ever takes a body.
		readHeaderTimeout = 5 * time.Second
		readTimeout       = 10 * time.Second
		idleTimeout       = 60 * time.Second
		// Above the API's requestTimeout (10 s), so http.TimeoutHandler's
		// error reaches the client before the write deadline cuts it.
		// shortcut: 30 s above that bound is not measured.
		writeTimeout = 30 * time.Second
		// Docker's default stop grace period (docker-compose.yml sets no
		// stop_grace_period): a longer wait would be cut by SIGKILL.
		shutdownTimeout = 10 * time.Second
	)
	srv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Probe requests path (/healthz or /readyz) from the ops server on this
// machine. The binaries call it for `<binary> healthcheck [path]`, because the
// runtime image has no shell or curl for a container healthcheck to use.
func Probe(opsAddr, path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	return Get(ctx, opsAddr, path)
}

// Get requests path from the server listening on addr on this machine and
// fails unless it answers 200.
func Get(ctx context.Context, addr, path string) error {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+port+path, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }() // read only: a close error loses nothing
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: status %d", path, resp.StatusCode)
	}
	return nil
}
