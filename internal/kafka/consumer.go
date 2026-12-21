// Consumer and Handler type: poll, process each partition in order (partitions in parallel, a partition paused while its batch runs, so one that finishes early is polled again without waiting for the others); per record: produce outputs, wait for acks, then commit; Revoked cancels a revoked partition's record in flight, uncommitted; Lost does too and never commits a lost partition.
// Gate blocks processing while a dependency is down, so the backlog waits in Redpanda instead of flooding the DLQ. BeforeBatch runs once per poll, before its records, while other partitions may be mid-record.
// Transient handler errors are retried, then sent to the DLQ, as is a record whose output the broker refuses as too large or invalid; knows nothing about CVEs.

package kafka

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"

	"cvetriage/internal/retry"
)

// Handler turns one input record into zero or more output records, which
// are produced in order, each acknowledged before the next. A
// retry.Permanent error goes straight to the dead-letter topic; any other
// error is retried first.
type Handler func(ctx context.Context, rec *kgo.Record) ([]*kgo.Record, error)

// client is the part of *kgo.Client the Consumer uses, so tests can fake it.
type client interface {
	PollRecords(ctx context.Context, maxPollRecords int) kgo.Fetches
	ProduceSync(ctx context.Context, rs ...*kgo.Record) kgo.ProduceResults
	CommitRecords(ctx context.Context, rs ...*kgo.Record) error
	PauseFetchPartitions(topicPartitions map[string][]int32) map[string][]int32
	ResumeFetchPartitions(topicPartitions map[string][]int32)
}

// maxPollRecords caps the records one poll hands out; a partition's share is
// its batch, and it is not polled again until the batch is done. With one
// busy partition it sets how long a graph load waits for the next poll
// (minutes, accepted), and how many records of a revoked partition still run
// after a rebalance. It does not bound read-ahead (franz-go buffers whole fetches) or replay after a crash
// (offsets are committed per record).
// shortcut: 24 is not measured, revisit if a graph load must apply sooner
// than 24 records of model time.
const maxPollRecords = 24

// maxOutageRounds is how many times one record is retried across dependency
// outages before it is dead-lettered after all.
// shortcut: 5 is not derived from a measured outage, and a record that keeps a
// dependency failing holds its partition for up to 5 x RETRY_ATTEMPTS tries;
// revisit once the drills record how many rounds a real model or database
// restart uses.
const maxOutageRounds = 5

// recordRefusals are the produce errors a broker gives for the record itself
// (too large, or malformed), which no replay can change. Only these send an
// input to the dead-letter topic when its output is refused.
var recordRefusals = []error{kerr.MessageTooLarge, kerr.RecordListTooLarge, kerr.InvalidRecord}

// Consumer runs the consume, process, produce, commit loop.
type Consumer struct {
	Client   client
	Handle   Handler
	DLQTopic string
	Retry    retry.Policy
	// Gate, when set, is called before each record and blocks until
	// processing may continue. It returns an error only when ctx ends.
	Gate func(ctx context.Context) error
	// Down, when set, reports whether a handler error was caused by an
	// unavailable dependency. Such a record is held and tried again after
	// the gate reopens instead of being dead-lettered: the failure says
	// nothing about the record. attempts counts every try of the record so
	// far. The returned error, err with Down's reason, is what is logged and
	// put on a dead-letter record.
	Down func(ctx context.Context, err error, attempts int) (bool, error)
	// Oldest, when set, is told the timestamp of the oldest record that
	// was fetched and is not finished yet, or the zero time when none is,
	// each time that changes. Its age is how long the lane has been behind.
	// shortcut: a partition whose fetched records are done is not counted
	// until the next poll, so the age can read low by up to one batch; good
	// enough against a threshold of a day, use the group lag if it is not.
	Oldest  func(ts time.Time)
	mu      sync.Mutex                   // guards heads and running
	heads   map[topicPartition]time.Time // timestamp of the record each partition is on
	running map[topicPartition]running   // the partitions being processed, for Revoked and Lost
	// BeforeBatch, when set, is called once per poll that hands out records,
	// before any of them is handled. Other partitions' batches may be
	// mid-record then, so it must only change what a record reads once, at
	// its start (worker.Reloading.Run takes the pipeline once per record).
	BeforeBatch func(ctx context.Context)
	// Observe, when set, is told the outcome of each record and how long
	// it took, so this package needs no metrics library.
	Observe func(outcome string, took time.Duration)
	// OnHold, when set, is called once per hold round, with the warning
	// that names the record and the round, so a held record shows in
	// metrics before it finishes.
	OnHold func()
	Log    *slog.Logger
}

// Run processes records until ctx is cancelled (returns nil) or a broker
// write fails (returns the error). On a write failure the process should
// exit: nothing was committed for the failed record, so a restart resumes
// from the last committed offset and replays it. A write the broker refuses
// for the record itself (recordRefusals: too large, invalid) sends the input
// to the dead-letter topic instead, since a replay would fail the same way.
func (c *Consumer) Run(ctx context.Context) error {
	// pollCtx ends the poll loop on a partition's error as well as on ctx;
	// partitions in flight keep ctx, so they finish as they did before.
	pollCtx, stopPolling := context.WithCancel(ctx)
	defer stopPolling()
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex // guards errs, written by one goroutine per partition
		errs []error
	)
	// Run returns only once every partition in flight has returned, so their
	// commits land first; errs is complete then.
	finish := func() error {
		wg.Wait()
		return errors.Join(errs...)
	}
	for {
		fetches := c.Client.PollRecords(pollCtx, maxPollRecords)
		if pollCtx.Err() != nil || fetches.IsClientClosed() {
			return finish()
		}
		if errs := fetches.Errors(); len(errs) > 0 {
			for _, e := range errs {
				c.Log.Error("fetch failed", "topic", e.Topic, "partition", e.Partition, "err", e.Err)
			}
			// A persistent fetch error (bad credentials, missing topic)
			// comes back every time franz-go retries, which it backs off
			// from about 250 ms up to 5 s (kgo's default RetryBackoffFn).
			// The pause caps the log at one line per error per second during
			// the short early backoffs, and delays a recovered fetch by at
			// most 1 s. shortcut: 1 s is not measured, revisit if fetch
			// errors still flood the log.
			const fetchErrorPause = time.Second
			select {
			case <-pollCtx.Done():
				return finish()
			case <-time.After(fetchErrorPause):
			}
		}

		// Records of one partition are handled in order, which keeps every
		// update for a CVE in sequence. Partitions run side by side, and the
		// loop polls again without waiting for them: a partition is paused
		// while its batch runs, so no poll hands its records to a second
		// goroutine, and resumed when the batch ends, so a partition that
		// finishes early gets its next records while the others still work.
		// franz-go drops a paused partition's buffered records without moving
		// its offset and fetches them again after the resume, so none is
		// skipped or taken out of order.
		ready := make(chan struct{}) // closed once BeforeBatch is done
		batch := false
		// Each partition is paused and registered for Revoked and Lost first,
		// then BeforeBatch runs, so a revoke or loss during it is not missed.
		fetches.EachPartition(func(p kgo.FetchTopicPartition) {
			if len(p.Records) == 0 {
				return
			}
			batch = true
			tp := map[string][]int32{p.Topic: {p.Partition}}
			c.Client.PauseFetchPartitions(tp)
			work, done := c.start(ctx, topicPartition{p.Topic, p.Partition})
			wg.Go(func() {
				// Resumed after done, so a later poll's start for this
				// partition cannot be undone by this one's done. A revoked or
				// lost partition is resumed too, and fetched as usual if it is
				// assigned here again.
				defer c.Client.ResumeFetchPartitions(tp)
				defer done()
				<-ready
				if err := c.processPartition(ctx, work, p.Records); err != nil {
					mu.Lock()
					errs = append(errs, err)
					mu.Unlock()
					stopPolling()
				}
			})
		})
		if batch && c.BeforeBatch != nil {
			c.BeforeBatch(ctx)
		}
		close(ready)
	}
}

// processPartition handles records in order and commits each one as soon as
// its outputs are acknowledged, so a crash replays at most the record in
// flight. It stops early, without error, when ctx ends, or when work ends
// (the partition was revoked) before the record's outputs are in hand: a
// handled record is finished on ctx, which takes milliseconds.
func (c *Consumer) processPartition(ctx, work context.Context, recs []*kgo.Record) error {
	p := topicPartition{recs[0].Topic, recs[0].Partition}
	defer c.head(p, time.Time{})
	for _, rec := range recs {
		if work.Err() != nil {
			return nil // revoked: the rest of the batch is the new owner's
		}
		// Records of a partition are handled in order, so the one in hand
		// is the partition's oldest unfinished record.
		c.head(p, rec.Timestamp)
		start := time.Now()
		attempts := 0
		var (
			out  []*kgo.Record
			herr error
		)
		for round := 1; ; round++ {
			if c.Gate != nil {
				if err := c.Gate(work); err != nil {
					return nil
				}
			}
			herr = retry.Do(work, c.Retry, func(ctx context.Context) error {
				attempts++
				var err error
				out, err = c.Handle(ctx, rec)
				return err
			})
			// Failed during an outage: wait at the gate and try the same
			// record again. The round limit stops one record that itself
			// breaks the dependency from blocking its partition forever.
			if herr == nil || retry.IsPermanent(herr) || work.Err() != nil || c.Down == nil {
				break
			}
			var down bool
			if down, herr = c.Down(work, herr, attempts); !down || round == maxOutageRounds {
				break
			}
			c.Log.Warn("dependency down, holding record",
				"topic", rec.Topic, "partition", rec.Partition, "offset", rec.Offset,
				"key", string(rec.Key), "attempts", attempts, "round", round, "err", herr)
			if c.OnHold != nil {
				c.OnHold()
			}
		}
		if ctx.Err() != nil || (herr != nil && work.Err() != nil) || context.Cause(work) == errLost {
			// Shutting down, or revoked, mid-record: leave it uncommitted so
			// it is replayed, here or by the new owner, rather than
			// dead-lettering a healthy record. Lost: the new owner may already
			// be on it, so its outputs are not sent here either.
			return nil
		}
		outcome := "ok"
		switch {
		case herr != nil:
			c.Log.Error("record failed, sending to dead-letter topic",
				"topic", rec.Topic, "partition", rec.Partition, "offset", rec.Offset,
				"key", string(rec.Key), "attempts", attempts, "err", herr)
			out = []*kgo.Record{dlqRecord(c.DLQTopic, rec, herr, attempts)}
			outcome = "dlq"
		case len(out) == 0:
			outcome = "skipped"
		}
		// One at a time, in the handler's order, each acknowledged before
		// the next: a failure part-way leaves the later outputs unsent and
		// the record uncommitted, so the replay sends them (see outputs in
		// internal/worker for why the result goes last).
		for _, r := range out {
			perr := c.Client.ProduceSync(ctx, r).FirstErr()
			if perr == nil {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			perr = fmt.Errorf("produce for %s[%d]@%d to %s: %w", rec.Topic, rec.Partition, rec.Offset, r.Topic, perr)
			// A refusal of this record itself would fail every replay of this
			// offset: dead-letter the input. Any other error, retriable or not
			// (an unauthorized topic, the network), is a fault of the setup that
			// every record would hit: fail the run, so nothing is committed and
			// the backlog is not moved to the dead-letter topic.
			if herr != nil || !slices.ContainsFunc(recordRefusals, func(e error) bool { return errors.Is(perr, e) }) {
				return perr
			}
			c.Log.Error("output refused, sending record to dead-letter topic",
				"topic", rec.Topic, "partition", rec.Partition, "offset", rec.Offset,
				"key", string(rec.Key), "err", perr)
			if derr := c.Client.ProduceSync(ctx, dlqRecord(c.DLQTopic, rec, perr, attempts)).FirstErr(); derr != nil {
				if ctx.Err() != nil {
					return nil
				}
				c.Log.Error("dead-letter write failed too, leaving record uncommitted",
					"topic", rec.Topic, "partition", rec.Partition, "offset", rec.Offset, "err", derr)
				return perr
			}
			outcome = "dlq"
			break
		}
		if c.Observe != nil {
			c.Observe(outcome, time.Since(start))
		}
		// Commit even during shutdown: this record is finished and its
		// outputs are acknowledged, so not committing would only cause
		// needless reprocessing.
		// A revoke waits for this commit (Revoked), so the new owner starts
		// after it. A partition lost outright (session expired) already has a
		// new owner, so Lost stops the record without this commit, and the
		// new owner replays it. Lost can land while the outputs are being
		// sent; that record is then sent twice, which the unchanged skip and
		// the sink's version guard absorb.
		if context.Cause(work) == errLost {
			return nil
		}
		// shortcut: one commit request per record, fine while a record costs seconds of model time; batch per poll if records ever get cheap.
		// 10 s is franz-go's per-request deadline (kgo RequestTimeoutOverhead
		// default): one commit attempt, not kgo's 30 s of retries, because
		// a lost commit costs only a replay.
		const commitTimeout = 10 * time.Second
		commitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), commitTimeout)
		err := c.Client.CommitRecords(commitCtx, rec)
		cancel()
		if err != nil {
			// Not fatal: the record is replayed later and the sink's version
			// guard makes the duplicate harmless.
			c.Log.Error("commit failed", "topic", rec.Topic, "partition", rec.Partition, "offset", rec.Offset, "err", err)
		}
	}
	return nil
}

type topicPartition struct {
	topic     string
	partition int32
}

// running is one partition's processing: cancel ends its work context, done
// is closed once its goroutine has returned.
type running struct {
	cancel context.CancelCauseFunc
	done   chan struct{}
}

// start registers p as processing and returns its work context and the func
// its goroutine calls when it returns.
func (c *Consumer) start(ctx context.Context, p topicPartition) (context.Context, func()) {
	work, cancel := context.WithCancelCause(ctx)
	r := running{cancel, make(chan struct{})}
	c.mu.Lock()
	if c.running == nil {
		c.running = map[topicPartition]running{}
	}
	c.running[p] = r
	c.mu.Unlock()
	return work, func() {
		c.mu.Lock()
		delete(c.running, p)
		c.mu.Unlock()
		cancel(nil)
		close(r.done)
	}
}

// Revoked is for kgo.OnPartitionsRevoked. It cancels the record in flight on
// each revoked partition and waits until its goroutine has returned, so the
// new owner never runs the same record beside it: a record still in its model
// call is left uncommitted, one already handled is produced and committed
// first. Without it the old owner would finish the call and alert, and the
// new owner would triage the record again and alert a second time.
// shortcut: a revoke landing between PollRecords returning and start is not
// seen, so that batch still runs here; the window is one loop over the
// fetches, against minutes of model time per record.
func (c *Consumer) Revoked(_ context.Context, _ *kgo.Client, revoked map[string][]int32) {
	c.stop(revoked, nil)
}

// errLost is the cause Lost cancels a partition's work with.
var errLost = errors.New("partition lost")

// Lost is for kgo.OnPartitionsLost (session expired, member fenced). It stops
// each lost partition like Revoked, but its record in flight is neither
// produced nor committed: the group already gave the partition to another
// member, which replays the record, so finishing it here would alert twice.
func (c *Consumer) Lost(_ context.Context, _ *kgo.Client, lost map[string][]int32) {
	c.stop(lost, errLost)
}

// stop cancels the work of each partition in parts with cause and waits until
// its goroutine has returned.
func (c *Consumer) stop(parts map[string][]int32, cause error) {
	var wait []chan struct{}
	c.mu.Lock()
	for topic, ps := range parts {
		for _, p := range ps {
			if r, ok := c.running[topicPartition{topic, p}]; ok {
				r.cancel(cause)
				wait = append(wait, r.done)
			}
		}
	}
	c.mu.Unlock()
	for _, d := range wait {
		<-d
	}
}

// head records ts as the timestamp of the record p is on; the zero time
// means p has none. It reports the oldest head to Oldest.
func (c *Consumer) head(p topicPartition, ts time.Time) {
	if c.Oldest == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.heads == nil {
		c.heads = map[topicPartition]time.Time{}
	}
	if ts.IsZero() {
		delete(c.heads, p)
	} else {
		c.heads[p] = ts
	}
	var oldest time.Time
	for _, t := range c.heads {
		if oldest.IsZero() || t.Before(oldest) {
			oldest = t
		}
	}
	c.Oldest(oldest)
}
