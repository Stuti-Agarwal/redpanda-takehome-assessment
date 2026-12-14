//go:build e2e

package e2e

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// modelProxy stands between the workers and the host's Ollama. It counts the
// calls, so the suite can show which server answered, and it can be taken
// down and brought back (/down, /up on its control port) for drill-model-down
// without touching the Ollama app itself.
// shortcut: the host Ollama behind this proxy is the only model path the suite
// supports; the bundled Ollama container needs its own MODEL_STOP/MODEL_START.
type modelProxy struct {
	addr     string // where the workers reach it, 127.0.0.1:port
	handler  http.Handler
	calls    atomic.Int64 // chat completions answered
	inflight atomic.Int64

	mu  sync.Mutex
	srv *http.Server
}

// startProxy checks that upstream lists model, then serves the proxy and its
// control port. It never pulls a model: a missing one stops the run.
func startProxy(t *testing.T, upstream, model string) (p *modelProxy, control string) {
	t.Helper()
	u, err := url.Parse(upstream)
	if err != nil {
		t.Fatalf("E2E_OLLAMA_URL: %v", err)
	}
	if err := listsModel(upstream, model); err != nil {
		t.Fatalf("model check: %v (this suite downloads nothing; pull it yourself or set E2E_MODEL)", err)
	}
	rp := httputil.NewSingleHostReverseProxy(u)
	rp.FlushInterval = -1
	p = &modelProxy{}
	p.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/chat/completions" {
			p.inflight.Add(1)
			defer p.inflight.Add(-1)
			defer p.calls.Add(1)
		}
		rp.ServeHTTP(w, r)
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p.addr = l.Addr().String()
	p.serve(l)

	ctl := http.NewServeMux()
	ctl.HandleFunc("POST /down", func(w http.ResponseWriter, _ *http.Request) { p.down() })
	ctl.HandleFunc("POST /up", func(w http.ResponseWriter, _ *http.Request) {
		if err := p.up(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	cl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cs := &http.Server{Handler: ctl, ReadHeaderTimeout: 5 * time.Second}
	go cs.Serve(cl)
	t.Cleanup(func() { cs.Close(); p.down() })
	return p, "http://" + cl.Addr().String()
}

func (p *modelProxy) serve(l net.Listener) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// No write timeout: a model call takes minutes on a CPU.
	p.srv = &http.Server{Handler: p.handler, ReadHeaderTimeout: 10 * time.Second}
	go p.srv.Serve(l)
}

// down closes the listener and every open connection, as a stopped server would.
func (p *modelProxy) down() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.srv != nil {
		p.srv.Close()
		p.srv = nil
	}
}

// up listens again on the same address.
func (p *modelProxy) up() error {
	p.mu.Lock()
	running := p.srv != nil
	p.mu.Unlock()
	if running {
		return nil
	}
	l, err := net.Listen("tcp", p.addr)
	if err != nil {
		return err
	}
	p.serve(l)
	return nil
}

// listsModel asks an Ollama server for its local models (/api/tags).
func listsModel(base, model string) error {
	c := http.Client{Timeout: 10 * time.Second}
	resp, err := c.Get(base + "/api/tags")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var tags struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tags); err != nil {
		return fmt.Errorf("%s/api/tags: %w", base, err)
	}
	if !slices.ContainsFunc(tags.Models, func(m struct {
		Name string `json:"name"`
	}) bool {
		return m.Name == model
	}) {
		return errors.New(base + " does not list " + model)
	}
	return nil
}
