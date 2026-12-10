// Do stops at Attempts and returns the last error.
// A Permanent error returns immediately without sleeping.
// Context cancellation interrupts the backoff.

package retry

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestDo(t *testing.T) {
	fast := Policy{Attempts: 3, Base: time.Millisecond, Max: 2 * time.Millisecond}
	ctx := context.Background()

	calls := 0
	err := Do(ctx, fast, func(context.Context) error { calls++; return fmt.Errorf("try %d", calls) })
	if calls != 3 || err == nil || err.Error() != "try 3" {
		t.Errorf("exhausted: %d calls, err %v; want 3 calls and the last error", calls, err)
	}

	calls = 0
	err = Do(ctx, fast, func(context.Context) error {
		if calls++; calls < 2 {
			return errors.New("transient")
		}
		return nil
	})
	if calls != 2 || err != nil {
		t.Errorf("recovered: %d calls, err %v", calls, err)
	}

	// A long backoff would show up as a timeout here if the permanent mark
	// were ignored; the deadline keeps that failure quick.
	calls = 0
	slow := Policy{Attempts: 5, Base: time.Hour, Max: time.Hour}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	start := time.Now()
	err = Do(bounded, slow, func(context.Context) error { calls++; return Permanent(errors.New("bad request")) })
	if calls != 1 || !IsPermanent(err) || time.Since(start) > time.Second {
		t.Errorf("permanent: %d calls, err %v, took %v", calls, err, time.Since(start))
	}
}

func TestDoStopsWhenContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	start := time.Now()
	// The delay is jittered between 0 and Base, so an hour-long Base makes
	// an immediate retry (which would hide a missed cancel) all but impossible.
	err := Do(ctx, Policy{Attempts: 5, Base: time.Hour, Max: time.Hour}, func(context.Context) error {
		calls++
		cancel()
		return errors.New("transient")
	})
	if calls != 1 || !errors.Is(err, context.Canceled) || time.Since(start) > time.Second {
		t.Errorf("%d calls, err %v, took %v; want 1 call and context.Canceled at once", calls, err, time.Since(start))
	}
}

func TestPermanent(t *testing.T) {
	if Permanent(nil) != nil {
		t.Error("Permanent(nil) must stay nil")
	}
	cause := errors.New("cause")
	wrapped := fmt.Errorf("outer: %w", Permanent(cause))
	if !IsPermanent(wrapped) || !errors.Is(wrapped, cause) {
		t.Error("the mark and the cause must both survive wrapping")
	}
	if IsPermanent(cause) {
		t.Error("a plain error is not permanent")
	}
}
