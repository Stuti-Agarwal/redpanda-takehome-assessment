// A broker that refuses the connection must show in the worker log: NewClient passes franz-go's warnings to slog.

package kafka

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"cvetriage/internal/config"
)

// syncBuffer is a bytes.Buffer safe for franz-go's goroutines to log into.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestClientLogsBrokerErrors(t *testing.T) {
	// A port that was just free: nothing listens there, so the dial is refused.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()

	var buf syncBuffer
	cl, err := NewClient(config.Kafka{Brokers: []string{addr}, Group: "g", InputTopic: "t"}, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if cl.Ping(ctx) == nil {
		t.Fatal("ping succeeded against a closed port")
	}
	if out := buf.String(); !strings.Contains(out, "level=WARN") || !strings.Contains(out, "unable to open connection to broker") || !strings.Contains(out, "source=franz-go") {
		t.Errorf("want franz-go's dial warning in the log, got:\n%s", out)
	}
}
