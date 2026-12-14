// Precedence holds a lower lane's model calls back while a higher lane's consumer group has records left; GroupLag reads that lag with kadm.
// A failed lag check lets the call through (fail open): a broken check must never stop a lane.

package kafka

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
)

// Precedence makes a caller wait while another consumer group has lag.
type Precedence struct {
	// Lag returns the records the other group has yet to finish.
	Lag func(ctx context.Context) (int64, error)
	// Every is how long to wait between checks while there is lag.
	Every time.Duration
	// OnError, when set, is told about a failed check; the caller proceeds.
	OnError func(error)
	// OnHold, when set, is told true when a caller starts waiting and false
	// when it stops, so a gauge can count the callers held.
	OnHold func(held bool)
}

// Wait returns nil once the other group has no lag or a check fails, and
// ctx's error if ctx ends first.
func (p Precedence) Wait(ctx context.Context) error {
	for held := false; ; {
		n, err := p.Lag(ctx)
		if err != nil && ctx.Err() == nil && p.OnError != nil {
			p.OnError(err)
		}
		if err != nil || n <= 0 {
			if held && p.OnHold != nil {
				p.OnHold(false)
			}
			return ctx.Err()
		}
		if !held && p.OnHold != nil {
			p.OnHold(true)
		}
		held = true
		select {
		case <-ctx.Done():
			if p.OnHold != nil {
				p.OnHold(false)
			}
			return ctx.Err()
		case <-time.After(p.Every):
		}
	}
}

// GroupLag returns a Lag that reads group's lag through cl: records past its
// committed offsets, summed over partitions. With idleIsZero, a group with no
// members counts as no lag: nobody is consuming it, so its records take no
// model time and holding back for them would only stall the caller
// (Precedence). Without it, a group with no members still counts the records
// past its commits, so a lane whose consumer has left or never fetches still
// shows its backlog (the worker's lane-lag gauge).
func GroupLag(cl *kgo.Client, group string, idleIsZero bool) func(context.Context) (int64, error) {
	adm := kadm.NewClient(cl)
	return func(ctx context.Context) (int64, error) {
		// franz-go's per-request deadline (kgo RequestTimeoutOverhead
		// default): a check slower than one request is treated as failed,
		// so a slow broker lets the caller through instead of holding it.
		const lagCheckTimeout = 10 * time.Second
		ctx, cancel := context.WithTimeout(ctx, lagCheckTimeout)
		defer cancel()
		lags, err := adm.Lag(ctx, group)
		if err != nil {
			return 0, err
		}
		l, ok := lags[group]
		if !ok {
			return 0, fmt.Errorf("group %s: not in the lag response", group)
		}
		// A group that never joined has no commits and no members: no lag.
		if errors.Is(l.DescribeErr, kerr.GroupIDNotFound) {
			return 0, nil
		}
		if err := l.Error(); err != nil {
			return 0, err
		}
		if idleIsZero && len(l.Members) == 0 {
			return 0, nil
		}
		for _, m := range l.Lag.Sorted() {
			if m.Err != nil {
				return 0, fmt.Errorf("group %s %s[%d]: %w", group, m.Topic, m.Partition, m.Err)
			}
		}
		return l.Lag.Total(), nil
	}
}
