// Consumer and Handler type: poll, process each partition in order (partitions in parallel); per record: produce outputs, wait for acks, then commit.
// Gate blocks processing while a dependency is down, so the backlog waits in Redpanda instead of flooding the DLQ. BeforeBatch runs once per poll, before its records.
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
}

// maxPollRecords caps the records one poll hands out. It sets how long a graph
// load waits for the batch (docs/tradeoffs.md: minutes, accepted) and how many
// records of a revoked partition still run after a rebalance. It does not
// bound read-ahead (franz-go buffers whole fetches) or replay after a crash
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
	Oldest func(ts time.Time)
	mu     sync.Mutex                   // guards heads
	heads  map[topicPartition]time.Time // timestamp of the record each partition is on
	// BeforeBatch, when set, is called once per poll, before any of its
	// records is handled and after every record of the poll before has
	// finished, so whatever it changes holds for one whole batch.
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
	for {
		fetches := c.Client.PollRecords(ctx, maxPollRecords)
		if ctx.Err() != nil || fetches.IsClientClosed() {
			return nil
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
			case <-ctx.Done():
				return nil
			case <-time.After(fetchErrorPause):
			}
		}

		if c.BeforeBatch != nil {
			c.BeforeBatch(ctx)
		}
		// Records of one partition are handled in order, which keeps every
		// update for a CVE in sequence. Partitions run side by side.
		var (
			wg   sync.WaitGroup
			mu   sync.Mutex // guards errs, written by one goroutine per partition
			errs []error
		)
		fetches.EachPartition(func(p kgo.FetchTopicPartition) {
			if len(p.Records) == 0 {
				return
			}
			wg.Go(func() {
				if err := c.processPartition(ctx, p.Records); err != nil {
					mu.Lock()
					errs = append(errs, err)
					mu.Unlock()
				}
			})
		})
		wg.Wait()
		if err := errors.Join(errs...); err != nil {
			return err
		}
	}
}

// processPartition handles records in order and commits each one as soon as
// its outputs are acknowledged, so a crash replays at most the record in
// flight. It stops early, without error, when ctx ends.
func (c *Consumer) processPartition(ctx context.Context, recs []*kgo.Record) error {
	p := topicPartition{recs[0].Topic, recs[0].Partition}
	defer c.head(p, time.Time{})
	for _, rec := range recs {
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
				if err := c.Gate(ctx); err != nil {
					return nil
				}
			}
			herr = retry.Do(ctx, c.Retry, func(ctx context.Context) error {
				attempts++
				var err error
				out, err = c.Handle(ctx, rec)
				return err
			})
			// Failed during an outage: wait at the gate and try the same
			// record again. The round limit stops one record that itself
			// breaks the dependency from blocking its partition forever.
			if herr == nil || retry.IsPermanent(herr) || ctx.Err() != nil || c.Down == nil {
				break
			}
			var down bool
			if down, herr = c.Down(ctx, herr, attempts); !down || round == maxOutageRounds {
				break
			}
			c.Log.Warn("dependency down, holding record",
				"topic", rec.Topic, "partition", rec.Partition, "offset", rec.Offset,
				"key", string(rec.Key), "attempts", attempts, "round", round, "err", herr)
			if c.OnHold != nil {
				c.OnHold()
			}
		}
		if ctx.Err() != nil {
			// Shutting down mid-record: leave it uncommitted so it is
			// replayed, rather than dead-lettering a healthy record.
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
		// If the partition moved to another worker while this record ran,
		// this late commit can set the group offset back to offset+1 after
		// the new owner committed further, until its next commit. That only
		// replays records, which the unchanged skip and the sink's version
		// guard absorb. BlockRebalanceOnPoll would prevent it, but would
		// stall every rebalance for the minutes one record takes.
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
