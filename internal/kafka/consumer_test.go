// Uses a fake client to assert ordering: produce ack happens before commit, and a failed produce never commits.
// A handler error after retries, or an output the broker refuses for good, yields one DLQ record with the right headers and the offset still commits.
// Shutdown mid-record and a closed gate leave records uncommitted; an outage holds a record instead of dead-lettering it; after a model 500 the client's canary decides between holding and dead-lettering (a 400 is not held); a fetch error does not spin; BeforeBatch runs once per poll; a partition is polled again while another is still working.

package kafka

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"

	"cvetriage/internal/config"
	"cvetriage/internal/llm"
	"cvetriage/internal/retry"
)

// fakeClient hands out queued fetches and records every produce and commit
// in the order they happen. Like franz-go it holds back a paused partition's
// records: a fetch waits until none of its partitions is paused. When the
// queue is empty and no partition is paused it ends the run.
type fakeClient struct {
	mu         sync.Mutex
	fetches    []kgo.Fetches
	stop       context.CancelFunc
	produceErr error
	failTopic  string // when set, produces to this topic fail with produceErr
	events     []string
	produced   []*kgo.Record
	polls      int
	paused     map[int32]bool // the topic is always cve.priority
}

func (f *fakeClient) PollRecords(ctx context.Context, _ int) kgo.Fetches {
	for {
		f.mu.Lock()
		if len(f.fetches) == 0 && len(f.paused) == 0 {
			f.stop()
			f.mu.Unlock()
			return nil
		}
		if len(f.fetches) > 0 && !f.holds(f.fetches[0]) {
			next := f.fetches[0]
			f.fetches = f.fetches[1:]
			f.mu.Unlock()
			return next
		}
		f.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Millisecond):
		}
	}
}

// holds reports whether fs has records of a paused partition.
func (f *fakeClient) holds(fs kgo.Fetches) bool {
	held := false
	fs.EachPartition(func(p kgo.FetchTopicPartition) { held = held || f.paused[p.Partition] })
	return held
}

func (f *fakeClient) PauseFetchPartitions(tps map[string][]int32) map[string][]int32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.paused == nil {
		f.paused = map[int32]bool{}
	}
	for _, p := range tps["cve.priority"] {
		f.paused[p] = true
	}
	return nil
}

func (f *fakeClient) ResumeFetchPartitions(tps map[string][]int32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range tps["cve.priority"] {
		delete(f.paused, p)
	}
}

func (f *fakeClient) ProduceSync(_ context.Context, rs ...*kgo.Record) kgo.ProduceResults {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out kgo.ProduceResults
	for _, r := range rs {
		err := f.produceErr
		if f.failTopic != "" && r.Topic != f.failTopic {
			err = nil
		}
		if err == nil {
			f.events = append(f.events, "produce "+r.Topic)
			f.produced = append(f.produced, r)
		}
		out = append(out, kgo.ProduceResult{Record: r, Err: err})
	}
	return out
}

func (f *fakeClient) CommitRecords(_ context.Context, rs ...*kgo.Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range rs {
		f.events = append(f.events, fmt.Sprintf("commit %d/%d", r.Partition, r.Offset))
	}
	return nil
}

func rec(partition int32, offset int64) *kgo.Record {
	return &kgo.Record{Topic: "cve.priority", Partition: partition, Offset: offset,
		Key: []byte(fmt.Sprintf("CVE-2026-%04d", offset)), Value: []byte(`{"n":1}`),
		Headers: []kgo.RecordHeader{{Key: "trace", Value: []byte("abc")}}}
}

func fetch(recs ...*kgo.Record) kgo.Fetches {
	byPartition := map[int32][]*kgo.Record{}
	for _, r := range recs {
		byPartition[r.Partition] = append(byPartition[r.Partition], r)
	}
	var parts []kgo.FetchPartition
	for p, rs := range byPartition {
		parts = append(parts, kgo.FetchPartition{Partition: p, Records: rs})
	}
	return kgo.Fetches{{Topics: []kgo.FetchTopic{{Topic: "cve.priority", Partitions: parts}}}}
}

// start builds a consumer over the given fetches. The returned run func
// runs it to the end and returns the fake and Run's error.
func start(t *testing.T, h Handler, fetches ...kgo.Fetches) (*Consumer, func() (*fakeClient, error)) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	fake := &fakeClient{fetches: fetches, stop: cancel}
	c := &Consumer{
		Client: fake, Handle: h, DLQTopic: "triage.dlq",
		Retry: retry.Policy{Attempts: 2, Base: time.Millisecond, Max: time.Millisecond},
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	return c, func() (*fakeClient, error) {
		err := c.Run(ctx)
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatal("consumer did not finish")
		}
		return fake, err
	}
}

func result(_ context.Context, in *kgo.Record) ([]*kgo.Record, error) {
	return []*kgo.Record{{Topic: "triage.results", Key: in.Key}}, nil
}

func TestProduceIsAcknowledgedBeforeCommit(t *testing.T) {
	_, run := start(t, result, fetch(rec(0, 5), rec(0, 6)), fetch(rec(0, 7)))
	fake, err := run()
	if err != nil {
		t.Fatal(err)
	}
	want := "produce triage.results, commit 0/5, produce triage.results, commit 0/6, produce triage.results, commit 0/7"
	if got := strings.Join(fake.events, ", "); got != want {
		t.Errorf("order:\n got %s\nwant %s", got, want)
	}
}

func TestPartitionsCommitTheirOwnOffsets(t *testing.T) {
	_, run := start(t, result, fetch(rec(0, 5), rec(1, 9), rec(0, 6), rec(2, 1)))
	fake, _ := run()
	commits := map[string]bool{}
	for _, e := range fake.events {
		if strings.HasPrefix(e, "commit") {
			commits[e] = true
		}
	}
	if len(fake.produced) != 4 || len(commits) != 4 || !commits["commit 0/5"] || !commits["commit 0/6"] || !commits["commit 1/9"] || !commits["commit 2/1"] {
		t.Errorf("events: %v", fake.events)
	}
}

func TestFailedProduceNeverCommits(t *testing.T) {
	c, run := start(t, result, fetch(rec(0, 5), rec(0, 6)))
	down := errors.New("broker unreachable")
	c.Client.(*fakeClient).produceErr = down
	fake, err := run()
	if !errors.Is(err, down) {
		t.Errorf("Run returned %v, want the produce error so the process exits and replays", err)
	}
	if len(fake.events) != 0 {
		t.Errorf("events after a failed produce: %v", fake.events)
	}
}

// A record whose own output failed is not committed, but the ones finished
// before it in the same poll are.
func TestFailedProduceCommitsOnlyFinishedRecords(t *testing.T) {
	c, run := start(t, nil, fetch(rec(0, 5), rec(0, 6), rec(0, 7)))
	fake := c.Client.(*fakeClient)
	c.Handle = func(ctx context.Context, in *kgo.Record) ([]*kgo.Record, error) {
		if in.Offset == 6 {
			fake.mu.Lock()
			fake.produceErr = errors.New("broker unreachable")
			fake.mu.Unlock()
		}
		return result(ctx, in)
	}
	_, err := run()
	if err == nil || strings.Join(fake.events, ", ") != "produce triage.results, commit 0/5" {
		t.Errorf("err %v, events %v", err, fake.events)
	}
}

func TestHandlerErrorGoesToDLQ(t *testing.T) {
	for name, c := range map[string]struct {
		err      error
		attempts string
	}{
		"transient error is retried first": {errors.New("model timeout"), "2"},
		"permanent error is not retried":   {retry.Permanent(errors.New("decode record: bad json")), "1"},
	} {
		calls := 0
		_, run := start(t, func(context.Context, *kgo.Record) ([]*kgo.Record, error) { calls++; return nil, c.err }, fetch(rec(3, 17)))
		fake, err := run()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := strings.Join(fake.events, ", "); got != "produce triage.dlq, commit 3/17" {
			t.Errorf("%s: events %s", name, got)
		}
		dlq := fake.produced[0]
		headers := map[string]string{}
		for _, h := range dlq.Headers {
			headers[h.Key] = string(h.Value)
		}
		want := map[string]string{"trace": "abc", "dlq-error": c.err.Error(), "dlq-attempts": c.attempts,
			"dlq-topic": "cve.priority", "dlq-partition": "3", "dlq-offset": "17"}
		if fmt.Sprint(headers) != fmt.Sprint(want) {
			t.Errorf("%s: headers %v, want %v", name, headers, want)
		}
		// Key and value unchanged, so a replay is a plain re-produce.
		if string(dlq.Key) != "CVE-2026-0017" || string(dlq.Value) != `{"n":1}` {
			t.Errorf("%s: dlq record key %q value %q", name, dlq.Key, dlq.Value)
		}
		if fmt.Sprint(calls) != c.attempts {
			t.Errorf("%s: handler called %d times", name, calls)
		}
	}
}

func TestSkippedRecordStillCommits(t *testing.T) {
	var seen []string
	c, run := start(t, func(context.Context, *kgo.Record) ([]*kgo.Record, error) { return nil, nil }, fetch(rec(0, 5)))
	c.Observe = func(outcome string, _ time.Duration) { seen = append(seen, outcome) }
	fake, _ := run()
	if strings.Join(fake.events, ", ") != "commit 0/5" || strings.Join(seen, ",") != "skipped" {
		t.Errorf("events %v, outcomes %v", fake.events, seen)
	}
}

func TestShutdownMidRecordLeavesItUncommitted(t *testing.T) {
	c, run := start(t, nil, fetch(rec(0, 5), rec(0, 6), rec(0, 7)))
	fake := c.Client.(*fakeClient)
	c.Handle = func(ctx context.Context, in *kgo.Record) ([]*kgo.Record, error) {
		if in.Offset == 6 {
			fake.stop() // shutdown arrives while this record is in flight
			return nil, ctx.Err()
		}
		return result(ctx, in)
	}
	_, err := run()
	// Offset 5 is finished and committed; 6 is neither dead-lettered nor
	// committed; 7 is never started.
	if err != nil || strings.Join(fake.events, ", ") != "produce triage.results, commit 0/5" {
		t.Errorf("err %v, events %v", err, fake.events)
	}
}

func TestClosedGateHoldsRecords(t *testing.T) {
	handled := 0
	c, run := start(t, func(ctx context.Context, in *kgo.Record) ([]*kgo.Record, error) {
		handled++
		return result(ctx, in)
	}, fetch(rec(0, 5)))
	fake := c.Client.(*fakeClient)
	c.Gate = func(ctx context.Context) error {
		fake.stop() // the dependency never comes back before shutdown
		<-ctx.Done()
		return ctx.Err()
	}
	if _, err := run(); err != nil || len(fake.events) != 0 || handled != 0 {
		t.Errorf("err %v, events %v, handler calls %d; want the record untouched", err, fake.events, handled)
	}
}

func TestOutageHoldsTheRecordInsteadOfDeadLettering(t *testing.T) {
	down := errors.New("model unavailable: circuit breaker open")
	isDown := func(_ context.Context, err error, _ int) (bool, error) { return errors.Is(err, down), err }

	// The dependency comes back on the third round: the record is processed.
	calls, gates, holds := 0, 0, 0
	c, run := start(t, func(ctx context.Context, in *kgo.Record) ([]*kgo.Record, error) {
		if calls++; calls <= 4 { // two rounds of two attempts
			return nil, down
		}
		return result(ctx, in)
	}, fetch(rec(0, 5)))
	c.Down = isDown
	c.Gate = func(context.Context) error { gates++; return nil }
	c.OnHold = func() { holds++ }
	fake, err := run()
	if err != nil || strings.Join(fake.events, ", ") != "produce triage.results, commit 0/5" || gates != 3 || holds != 2 {
		t.Errorf("err %v, events %v, gate waits %d, holds %d", err, fake.events, gates, holds)
	}

	// It never comes back: after maxOutageRounds the record is dead-lettered
	// so it cannot block its partition forever.
	calls = 0
	c, run = start(t, func(context.Context, *kgo.Record) ([]*kgo.Record, error) { calls++; return nil, down }, fetch(rec(0, 5)))
	c.Down = isDown
	fake, _ = run()
	if strings.Join(fake.events, ", ") != "produce triage.dlq, commit 0/5" || calls != maxOutageRounds*2 {
		t.Errorf("events %v, handler calls %d", fake.events, calls)
	}

	// An error that is not an outage is dead-lettered after one round.
	calls = 0
	c, run = start(t, func(context.Context, *kgo.Record) ([]*kgo.Record, error) { calls++; return nil, errors.New("other") }, fetch(rec(0, 5)))
	c.Down = isDown
	if _, err := run(); err != nil || calls != 2 {
		t.Errorf("err %v, handler calls %d, want 2", err, calls)
	}
}

// A crashed Ollama runner and a record that crashes it both answer 500. The
// real llm Hold (the worker's Down, model part) sends a canary to tell them
// apart; the gate is the worker's, database part left out.
func TestModelServer500(t *testing.T) {
	for name, c := range map[string]struct {
		status   int
		fails    func(call int, canary bool) bool // which model calls (from 1, canaries included) get status
		attempts int                              // RETRY_ATTEMPTS
		events   string
		tries    int
		reason   string // in the dead-letter header
	}{
		"server down, canary fails too: held": {500, func(n int, _ bool) bool { return n <= 3 }, 2,
			"produce triage.results, commit 0/5", 3, ""},
		"record crashes it, canary answers: dead-lettered": {500, func(_ int, canary bool) bool { return !canary }, 2,
			"produce triage.dlq, commit 0/5", 2, "canary answered after 2 tries"},
		"one try per round: still two tries": {500, func(_ int, canary bool) bool { return !canary }, 1,
			"produce triage.dlq, commit 0/5", 2, "canary answered after 2 tries"},
		"one 500, then an answer": {500, func(n int, _ bool) bool { return n == 1 }, 2,
			"produce triage.results, commit 0/5", 2, ""},
		"rate limited: held until the gate's canary is answered": {429, func(n int, _ bool) bool { return n <= 2 }, 2,
			"produce triage.results, commit 0/5", 3, ""},
		// More 429s than maxOutageRounds rounds of tries, while /models answers.
		"quota out for longer than the outage rounds: held, not dead-lettered": {429, func(n int, _ bool) bool { return n <= 3*maxOutageRounds }, 2,
			"produce triage.results, commit 0/5", 3, ""},
		"bad request: no canary, dead-lettered at once": {400, func(_ int, canary bool) bool { return !canary }, 2,
			"produce triage.dlq, commit 0/5", 1, "status 400"},
	} {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/models" {
				_, _ = io.WriteString(w, `{"data":[{"id":"m"}]}`)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			if c.fails(int(calls.Add(1)), strings.Contains(string(raw), "Say ok.")) {
				w.WriteHeader(c.status)
				_, _ = io.WriteString(w, `{"error":"llama-server process no longer running: -1 "}`)
				return
			}
			_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"{}"}}]}`)
		}))
		t.Cleanup(srv.Close)
		// Two failures open it, so the record's own 500s do: the canary must skip it.
		breaker := &llm.Breaker{Failures: 2, Cooldown: time.Millisecond}
		model := llm.New(config.LLM{BaseURL: srv.URL, Model: "m", Timeout: 5 * time.Second}, breaker)
		tries := 0
		con, run := start(t, func(ctx context.Context, in *kgo.Record) ([]*kgo.Record, error) {
			tries++
			if _, err := model.Complete(ctx, "s", "u", nil); err != nil {
				return nil, err
			}
			return result(ctx, in)
		}, fetch(rec(0, 5)))
		con.Retry.Attempts = c.attempts
		con.Gate = model.Wait
		con.Down = model.Hold
		fake, err := run()
		if got := strings.Join(fake.events, ", "); err != nil || got != c.events || tries != c.tries {
			t.Errorf("%s: err %v, events %s, tries %d; want %s, %d tries", name, err, got, tries, c.events, c.tries)
		}
		for _, r := range fake.produced {
			for _, h := range r.Headers {
				if h.Key == "dlq-error" && !strings.Contains(string(h.Value), c.reason) {
					t.Errorf("%s: dead-letter reason %q, want it to say %q", name, h.Value, c.reason)
				}
			}
		}
	}
}

func TestFetchErrorDoesNotSpin(t *testing.T) {
	broken := kgo.Fetches{{Topics: []kgo.FetchTopic{{Topic: "cve.priority",
		Partitions: []kgo.FetchPartition{{Partition: 0, Err: errors.New("TOPIC_AUTHORIZATION_FAILED")}}}}}}
	fake := &errClient{fetch: broken}
	c := &Consumer{Client: fake, Handle: result, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Errorf("Run: %v", err)
	}
	if fake.polls > 2 {
		t.Errorf("%d polls in 300ms against a persistent fetch error", fake.polls)
	}
}

// errClient returns the same failed fetch on every poll.
type errClient struct {
	fakeClient
	fetch kgo.Fetches
}

func (e *errClient) PollRecords(context.Context, int) kgo.Fetches {
	e.polls++
	return e.fetch
}

// A crash while record 2 of a poll is in flight must not replay record 1:
// its offset is committed before record 2 starts.
func TestEachRecordIsCommittedBeforeTheNextStarts(t *testing.T) {
	var fake *fakeClient
	var before []string
	c, run := start(t, func(ctx context.Context, in *kgo.Record) ([]*kgo.Record, error) {
		if in.Offset == 6 {
			fake.mu.Lock()
			before = append([]string(nil), fake.events...)
			fake.mu.Unlock()
		}
		return result(ctx, in)
	}, fetch(rec(0, 5), rec(0, 6), rec(0, 7)))
	fake = c.Client.(*fakeClient)
	if _, err := run(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(before, ", "); got != "produce triage.results, commit 0/5" {
		t.Errorf("when record 2 started: %q, want record 1 produced and committed", got)
	}
}

// The alert produce fails after the triage: the record is not committed,
// and its replay still sends the alert. The handler stands in for the
// worker: it puts the alert before the result, and skips a CVE whose
// result is already stored, as the pipeline's unchanged check does.
func TestFailedAlertIsSentOnReplay(t *testing.T) {
	c, run := start(t, nil, fetch(rec(0, 5)))
	fake := c.Client.(*fakeClient)
	fake.produceErr, fake.failTopic = errors.New("alerts partition offline"), "triage.alerts"
	c.Handle = func(_ context.Context, in *kgo.Record) ([]*kgo.Record, error) {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		for _, r := range fake.produced {
			if r.Topic == "triage.results" && string(r.Key) == string(in.Key) {
				return nil, nil
			}
		}
		return []*kgo.Record{{Topic: "triage.alerts", Key: in.Key}, {Topic: "triage.results", Key: in.Key}}, nil
	}
	if _, err := run(); err == nil {
		t.Fatal("a failed alert produce must fail the run so the record is replayed")
	}
	// The process restarts and the uncommitted record is fetched again.
	fake.mu.Lock()
	fake.produceErr, fake.failTopic, fake.fetches = nil, "", []kgo.Fetches{fetch(rec(0, 5))}
	fake.mu.Unlock()
	if _, err := run(); err != nil {
		t.Fatal(err)
	}
	want := "produce triage.alerts, produce triage.results, commit 0/5"
	if got := strings.Join(fake.events, ", "); got != want {
		t.Errorf("events:\n got %s\nwant %s", got, want)
	}
}

// Oldest reports the oldest record in hand across partitions, moves on as
// records finish, and reports the zero time once none is left.
func TestOldestIsTheOldestUnfinishedRecord(t *testing.T) {
	base := time.Unix(1_765_000_000, 0)
	at := func(r *kgo.Record, sec int) *kgo.Record {
		r.Timestamp = base.Add(time.Duration(sec) * time.Second)
		return r
	}
	var (
		mu         sync.Mutex
		oldest     time.Time
		seen       = map[int64]time.Time{}
		in, looked sync.WaitGroup
	)
	in.Add(2)
	looked.Add(2)
	handle := func(ctx context.Context, r *kgo.Record) ([]*kgo.Record, error) {
		look := func() {
			mu.Lock()
			seen[r.Offset] = oldest
			mu.Unlock()
		}
		if r.Offset == 6 {
			// Partition 0 is polled again as soon as its batch is done, so
			// partition 1 may still be finishing: wait for its head to clear.
			for {
				mu.Lock()
				o := oldest
				mu.Unlock()
				if !o.Before(r.Timestamp) || ctx.Err() != nil {
					break
				}
				time.Sleep(time.Millisecond)
			}
			look()
			return result(ctx, r)
		}
		// The first poll's two records wait for each other before they look
		// and again after, so both partitions are in hand when they look.
		in.Done()
		in.Wait()
		look()
		looked.Done()
		looked.Wait()
		return result(ctx, r)
	}
	c, run := start(t, handle, fetch(at(rec(0, 5), 2), at(rec(1, 9), 1)), fetch(at(rec(0, 6), 3)))
	c.Oldest = func(ts time.Time) {
		mu.Lock()
		oldest = ts
		mu.Unlock()
	}
	if _, err := run(); err != nil {
		t.Fatal(err)
	}
	want := map[int64]time.Time{5: base.Add(time.Second), 9: base.Add(time.Second), 6: base.Add(3 * time.Second)}
	if fmt.Sprint(seen) != fmt.Sprint(want) || !oldest.IsZero() {
		t.Errorf("oldest while handling: %v, want %v; after the run: %v, want zero", seen, want, oldest)
	}
}

// BeforeBatch runs once per poll, before that poll's records.
func TestBeforeBatchRunsOncePerPoll(t *testing.T) {
	c, run := start(t, result, fetch(rec(0, 5), rec(0, 6)), fetch(rec(0, 7)))
	fake := c.Client.(*fakeClient)
	c.BeforeBatch = func(context.Context) {
		fake.mu.Lock()
		fake.events = append(fake.events, "batch")
		fake.mu.Unlock()
	}
	if _, err := run(); err != nil {
		t.Fatal(err)
	}
	var at []int
	for i, e := range fake.events {
		if e == "batch" {
			at = append(at, i)
		}
	}
	// Two records of two events each between the two batches.
	if fmt.Sprint(at) != "[0 5]" || len(fake.events) != 8 {
		t.Errorf("events: %v", fake.events)
	}
}

// An output the broker refuses for good (here, too large) cannot succeed on
// a replay, so the input goes to the dead-letter topic and is committed
// instead of failing the run on the same offset forever.
func TestUnsendableOutputGoesToDLQ(t *testing.T) {
	var seen []string
	c, run := start(t, result, fetch(rec(0, 5)))
	c.Observe = func(outcome string, _ time.Duration) { seen = append(seen, outcome) }
	fake := c.Client.(*fakeClient)
	fake.produceErr, fake.failTopic = kerr.MessageTooLarge, "triage.results"
	if _, err := run(); err != nil {
		t.Fatalf("Run returned %v, want the record dead-lettered", err)
	}
	if got := strings.Join(fake.events, ", "); got != "produce triage.dlq, commit 0/5" || strings.Join(seen, ",") != "dlq" {
		t.Fatalf("events %s, outcomes %v", got, seen)
	}
	var cause string
	for _, h := range fake.produced[0].Headers {
		if h.Key == "dlq-error" {
			cause = string(h.Value)
		}
	}
	if !strings.Contains(cause, "triage.results") || !strings.Contains(cause, "MESSAGE_TOO_LARGE") {
		t.Errorf("dlq-error %q does not name the topic and the produce error", cause)
	}
	if string(fake.produced[0].Key) != "CVE-2026-0005" {
		t.Errorf("dead-lettered key %q, want the input's", fake.produced[0].Key)
	}
}

// A refusal that is not about the record (here: the worker may not write
// the output topic) would hit every record: the run fails and nothing is
// committed or dead-lettered, so the backlog stays where it is.
func TestUnauthorizedOutputFailsTheRun(t *testing.T) {
	c, run := start(t, result, fetch(rec(0, 5), rec(0, 6)))
	fake := c.Client.(*fakeClient)
	fake.produceErr, fake.failTopic = kerr.TopicAuthorizationFailed, "triage.results"
	if _, err := run(); !errors.Is(err, kerr.TopicAuthorizationFailed) || len(fake.events) != 0 {
		t.Errorf("err %v, events %v: want the run failed with nothing produced or committed", err, fake.events)
	}
}

// When the dead-letter write is refused too, nothing is committed and the
// run fails, as for any other failed write.
func TestUnsendableDLQFailsTheRun(t *testing.T) {
	c, run := start(t, result, fetch(rec(0, 5)))
	c.Client.(*fakeClient).produceErr = kerr.TopicAuthorizationFailed
	fake, err := run()
	if !errors.Is(err, kerr.TopicAuthorizationFailed) || len(fake.events) != 0 {
		t.Errorf("err %v, events %v", err, fake.events)
	}
}

// revokeWhenStarted calls Revoked for partition 0 once its record is in the
// handler, and returns the events seen when Revoked came back.
func revokeWhenStarted(c *Consumer, fake *fakeClient, started <-chan struct{}) <-chan []string {
	seen := make(chan []string, 1)
	go func() {
		<-started
		c.Revoked(context.Background(), nil, map[string][]int32{"cve.priority": {0}})
		fake.mu.Lock()
		seen <- append([]string(nil), fake.events...)
		fake.mu.Unlock()
	}()
	return seen
}

// A rebalance takes partition 0 while its record is in a long model call:
// the call is cancelled and the record left uncommitted for the new owner,
// while partition 1 carries on.
func TestRevokeCancelsTheRecordInFlight(t *testing.T) {
	started := make(chan struct{})
	var once sync.Once
	c, run := start(t, func(ctx context.Context, in *kgo.Record) ([]*kgo.Record, error) {
		if in.Partition == 0 {
			once.Do(func() { close(started) })
			<-ctx.Done() // the model call runs until the partition is revoked
			return nil, ctx.Err()
		}
		return result(ctx, in)
	}, fetch(rec(0, 5), rec(1, 6)))
	fake := c.Client.(*fakeClient)
	seen := revokeWhenStarted(c, fake, started)
	if _, err := run(); err != nil {
		t.Fatal(err)
	}
	<-seen
	if got := strings.Join(fake.events, ", "); got != "produce triage.results, commit 1/6" {
		t.Errorf("events %q, want only partition 1's record produced and committed", got)
	}
}

// A record whose call returns as the revoke arrives is finished, and
// Revoked returns only after its commit, so the new owner starts after it.
// The next record of the batch is left to the new owner.
func TestRevokeWaitsForAHandledRecord(t *testing.T) {
	started := make(chan struct{})
	c, run := start(t, func(ctx context.Context, in *kgo.Record) ([]*kgo.Record, error) {
		if in.Offset == 6 {
			t.Error("the record after the revoke was started")
			return nil, nil
		}
		close(started)
		<-ctx.Done() // the answer arrives just as the revoke does
		return result(ctx, in)
	}, fetch(rec(0, 5), rec(0, 6)))
	fake := c.Client.(*fakeClient)
	seen := revokeWhenStarted(c, fake, started)
	if _, err := run(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(<-seen, ", "); got != "produce triage.results, commit 0/5" {
		t.Errorf("when Revoked returned: %q, want the record produced and committed", got)
	}
}

// The group drops this member while partition 0's answer arrives: the new
// owner replays the record, so it is neither produced nor committed here, and
// the rest of the batch is not started. Partition 1 is not lost and carries on.
func TestLostNeverProducesOrCommits(t *testing.T) {
	started := make(chan struct{})
	c, run := start(t, func(ctx context.Context, in *kgo.Record) ([]*kgo.Record, error) {
		switch in.Offset {
		case 6:
			t.Error("the record after the loss was started")
			return nil, nil
		case 5:
			close(started)
			<-ctx.Done() // the answer arrives just as the loss does
		}
		return result(ctx, in)
	}, fetch(rec(0, 5), rec(0, 6), rec(1, 7)))
	fake := c.Client.(*fakeClient)
	lost := make(chan struct{})
	go func() {
		<-started
		c.Lost(context.Background(), nil, map[string][]int32{"cve.priority": {0}})
		close(lost)
	}()
	if _, err := run(); err != nil {
		t.Fatal(err)
	}
	<-lost
	if got := strings.Join(fake.events, ", "); got != "produce triage.results, commit 1/7" {
		t.Errorf("events %q, want only partition 1's record produced and committed", got)
	}
}

// Partition 0 is in a long model call while partition 1 finishes its batch:
// partition 1's next records are polled and handled without waiting for it.
func TestFinishedPartitionDoesNotWaitForTheSlowest(t *testing.T) {
	release, second := make(chan struct{}), make(chan struct{})
	_, run := start(t, func(ctx context.Context, in *kgo.Record) ([]*kgo.Record, error) {
		switch in.Offset {
		case 5:
			select {
			case <-release:
			case <-ctx.Done():
			}
		case 8:
			close(second)
		}
		return result(ctx, in)
	}, fetch(rec(0, 5), rec(1, 7)), fetch(rec(1, 8)))
	go func() {
		select {
		case <-second:
		case <-time.After(2 * time.Second):
			t.Error("partition 1's second poll waited for partition 0's batch")
		}
		close(release)
	}()
	fake, err := run()
	if err != nil {
		t.Fatal(err)
	}
	commits := 0
	for _, e := range fake.events {
		if strings.HasPrefix(e, "commit") {
			commits++
		}
	}
	if commits != 3 {
		t.Errorf("events %v, want all three records committed", fake.events)
	}
}
