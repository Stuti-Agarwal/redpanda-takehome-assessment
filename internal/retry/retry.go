// Policy{Attempts, Base, Max} and Do: exponential backoff with jitter that stops when the context ends.
// Permanent(err) marks an error as not worth retrying; IsPermanent reads the mark.
// The one retry implementation, reused by llm, fetch and kafka.

package retry

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"
)

// Policy bounds how long a failing call can be retried.
type Policy struct {
	Attempts int           // total tries, including the first
	Base     time.Duration // delay before the second try
	Max      time.Duration // cap on any single delay
}

type permanent struct{ err error }

func (p permanent) Error() string { return p.err.Error() }
func (p permanent) Unwrap() error { return p.err }

// Permanent wraps err so Do returns it immediately instead of retrying.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return permanent{err}
}

// IsPermanent reports whether err, or anything it wraps, was marked Permanent.
func IsPermanent(err error) bool {
	var p permanent
	return errors.As(err, &p)
}

// Do calls fn until it succeeds, returns a Permanent error, the attempts run
// out or ctx ends. It returns the last error from fn.
func Do(ctx context.Context, p Policy, fn func(context.Context) error) error {
	var err error
	delay := p.Base
	for attempt := 1; ; attempt++ {
		if err = fn(ctx); err == nil || IsPermanent(err) || attempt >= p.Attempts {
			return err
		}
		// Full jitter spreads retries from many workers so they do not hit
		// a recovering dependency at the same instant.
		wait := time.Duration(rand.Int64N(int64(delay) + 1))
		select {
		case <-ctx.Done():
			return errors.Join(err, ctx.Err())
		case <-time.After(wait):
		}
		if delay *= 2; delay > p.Max {
			delay = p.Max
		}
	}
}
