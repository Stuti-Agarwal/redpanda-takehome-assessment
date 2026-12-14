// Precedence.Wait with a fake lag source: holds while there is lag, proceeds at 0 or on a failed check (fail open), and a cancelled context ends the wait.
// GroupLag against kfake: a member's uncommitted records are lag; a group nobody is consuming is not, unless idleIsZero is false.

package kafka

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kfake"
	"github.com/twmb/franz-go/pkg/kgo"
)

// lags answers each check with the next value; an error value fails the check.
func lags(seq ...any) (func(context.Context) (int64, error), *int) {
	calls := 0
	return func(context.Context) (int64, error) {
		v := seq[min(calls, len(seq)-1)]
		calls++
		if err, ok := v.(error); ok {
			return 0, err
		}
		return int64(v.(int)), nil
	}, &calls
}

func TestPrecedenceWait(t *testing.T) {
	boom := errors.New("broker unreachable")
	for _, tc := range []struct {
		name   string
		seq    []any
		checks int
		holds  []bool
		errs   int
	}{
		{"no lag", []any{0}, 1, nil, 0},
		{"waits until lag is 0", []any{2, 1, 0}, 3, []bool{true, false}, 0},
		{"check fails: proceeds", []any{boom}, 1, nil, 1},
		{"fails while held: proceeds", []any{1, boom}, 2, []bool{true, false}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lag, calls := lags(tc.seq...)
			var holds []bool
			errs := 0
			p := Precedence{Lag: lag, Every: time.Millisecond,
				OnError: func(error) { errs++ }, OnHold: func(h bool) { holds = append(holds, h) }}
			if err := p.Wait(context.Background()); err != nil {
				t.Fatalf("Wait = %v, want nil", err)
			}
			if *calls != tc.checks || errs != tc.errs || !slices.Equal(holds, tc.holds) {
				t.Errorf("checks %d (want %d), errors %d (want %d), holds %v (want %v)", *calls, tc.checks, errs, tc.errs, holds, tc.holds)
			}
		})
	}
}

func TestPrecedenceWaitEndsOnCancel(t *testing.T) {
	lag, _ := lags(1)
	held := make(chan bool, 2)
	p := Precedence{Lag: lag, Every: time.Hour, OnHold: func(h bool) { held <- h }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- p.Wait(ctx) }()
	<-held
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Wait = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Wait did not return after cancel")
	}
	if h := <-held; h {
		t.Error("the hold was not released on cancel")
	}
}

func TestGroupLag(t *testing.T) {
	const topic, group = "cve.priority", "triage-priority"
	cluster, err := kfake.NewCluster(kfake.NumBrokers(1), kfake.SeedTopics(1, topic))
	if err != nil {
		t.Fatal(err)
	}
	defer cluster.Close()
	ctx := context.Background()
	admin, err := kgo.NewClient(kgo.SeedBrokers(cluster.ListenAddrs()...))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	lag := GroupLag(admin, group, true)
	// The lane-lag gauge reads its own group whether or not a member is up.
	backlog := GroupLag(admin, group, false)

	// Never consumed: no members, no commits.
	if n, err := lag(ctx); err != nil || n != 0 {
		t.Fatalf("unknown group: lag %d, err %v; want 0, nil", n, err)
	}
	if n, err := backlog(ctx); err != nil || n != 0 {
		t.Fatalf("unknown group: backlog %d, err %v; want 0, nil", n, err)
	}
	for range 3 {
		if err := admin.ProduceSync(ctx, &kgo.Record{Topic: topic, Value: []byte("x")}).FirstErr(); err != nil {
			t.Fatal(err)
		}
	}
	member, err := kgo.NewClient(kgo.SeedBrokers(cluster.ListenAddrs()...), kgo.ConsumerGroup(group),
		kgo.ConsumeTopics(topic), kgo.DisableAutoCommit(), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	if err != nil {
		t.Fatal(err)
	}
	// All fetched, the first committed: the worker is on the second.
	var recs []*kgo.Record
	for len(recs) < 3 {
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		recs = append(recs, member.PollFetches(pctx).Records()...)
		timedOut := pctx.Err() != nil
		cancel()
		if timedOut {
			t.Fatal("member fetched nothing")
		}
	}
	if err := member.CommitRecords(ctx, recs[0]); err != nil {
		t.Fatal(err)
	}
	if n, err := lag(ctx); err != nil || n != 2 {
		t.Fatalf("member with 2 uncommitted: lag %d, err %v; want 2, nil", n, err)
	}
	// The worker stopped: the 2 records stay, but nobody is using the model for them.
	member.Close()
	if n, err := lag(ctx); err != nil || n != 0 {
		t.Fatalf("group with no members: lag %d, err %v; want 0, nil", n, err)
	}
	if n, err := backlog(ctx); err != nil || n != 2 {
		t.Fatalf("group with no members: backlog %d, err %v; want 2, nil", n, err)
	}
}
