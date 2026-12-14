// Breaker: opens after N consecutive transient failures and stays open for a cooldown.
// Do wraps a call; Wait blocks a caller while the breaker is open and closes it again once a probe succeeds.
// No dependency on Kafka; the worker passes Wait to the consumer as its gate.

package llm

import (
	"context"
	"errors"
	"sync"
	"time"

	"cvetriage/internal/retry"
)

// ErrOpen is returned by Do while the breaker is open. It is transient: the
// caller should try again later, not dead-letter the record.
var ErrOpen = errors.New("model unavailable: circuit breaker open")

// Breaker stops calls to a dependency that keeps failing, so a model outage
// costs one failed call per record instead of every retry of every record.
type Breaker struct {
	Failures int           // consecutive transient failures that open it
	Cooldown time.Duration // how long it stays open before a probe
	// OnChange, when set, is told each time the breaker opens or closes.
	OnChange func(open bool)

	mu     sync.Mutex // guards count and isOpen; the exported fields are set once before use
	count  int
	isOpen bool
}

// Do runs fn unless the breaker is open. Permanent errors (a bad request)
// say nothing about the dependency's health, so they do not count. A 429
// opens it at once.
func (b *Breaker) Do(ctx context.Context, fn func(context.Context) error) error {
	if b.Open() {
		return ErrOpen
	}
	err := fn(ctx)
	switch {
	case err == nil:
		b.set(func(int) (int, bool) { return 0, false })
	case retry.IsPermanent(err) || ctx.Err() != nil:
		// A bad request or a cancelled caller is not a failing model.
	case Reason(err) == "rate_limit":
		// The server said to back off. Counting would let a call that slips
		// through between two 429s reset the count, and the held records
		// would then retry at once and use up their outage rounds.
		b.set(func(n int) (int, bool) { return n + 1, true })
	default:
		b.set(func(n int) (int, bool) { return n + 1, n+1 >= b.Failures })
	}
	return err
}

// Open reports whether calls are currently being refused.
func (b *Breaker) Open() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.isOpen
}

// Wait returns immediately while the breaker is closed. While it is open it
// sleeps for the cooldown, runs probe, and closes the breaker when the probe
// succeeds. It returns an error only when ctx ends.
func (b *Breaker) Wait(ctx context.Context, probe func(context.Context) error) error {
	for b.Open() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(b.Cooldown):
		}
		if probe(ctx) == nil {
			b.set(func(int) (int, bool) { return 0, false })
		}
	}
	return ctx.Err()
}

// set updates the failure count and state in one step, so concurrent calls
// cannot lose a failure, and reports a change of state outside the lock.
func (b *Breaker) set(next func(count int) (int, bool)) {
	b.mu.Lock()
	was := b.isOpen
	b.count, b.isOpen = next(b.count)
	now := b.isOpen
	b.mu.Unlock()
	if was != now && b.OnChange != nil {
		b.OnChange(now)
	}
}
