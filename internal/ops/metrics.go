// Metrics struct and NewMetrics: Prometheus counters and histograms on an injected registry.
// Covers records by outcome, LLM latency and errors, repair attempts, results by status, pages by vendor evidence, fetch failures, breaker state, whether the fallback model is in use, canaries after a model 5xx, verify failures by reason, hold rounds, calls held for the priority lane, failed lag checks, inventory reload failures, the time the served inventory was built and the timestamp of the oldest unfinished lane record.
// Passed into adapters and glue; pure logic packages take none.

package ops

import "github.com/prometheus/client_golang/prometheus"

// Metrics is every metric the worker reports. Fields are exported so the
// package that observes an event records it directly.
type Metrics struct {
	Records        *prometheus.CounterVec   // by outcome: ok, skipped, dlq
	StaleSkips     prometheus.Counter       // records older than the stored result, skipped before the model (also in Records as skipped)
	HandlerSeconds prometheus.Histogram     // whole-record processing time
	LLMSeconds     *prometheus.HistogramVec // by step: route, extract, decide, verify; includes LLMWait
	LLMWait        prometheus.Histogram     // time a call waited for a free slot (LLM_MAX_CONCURRENCY) and, in the standard lane, for the priority lane
	LLMErrors      *prometheus.CounterVec   // by step
	LLMTokens      *prometheus.CounterVec   // by direction: prompt, completion; what a hosted model bills
	Repairs        prometheus.Counter       // extraction repair attempts
	Results        *prometheus.CounterVec   // by status and priority
	SourceEvidence *prometheus.CounterVec   // pages read, by vendor evidence: nvd_tag, repo_org, domain_alias, domain, none
	FetchFailures  prometheus.Counter       // advisory fetches that failed
	BreakerOpen    prometheus.Gauge         // 1 while the model is considered down
	OnFallback     prometheus.Gauge         // 1 while the worker calls LLM_FALLBACK_URL, chosen at start or moved to when the main endpoint's breaker opened
	Canaries       *prometheus.CounterVec   // canaries sent after a model 5xx, by answered: true (the record is suspect), false (held)
	VerifyFailures *prometheus.CounterVec   // by reason: timeout, rate_limit, 5xx, other (each failed try), exhausted (verify gave up, result sent to review)
	Holds          prometheus.Counter       // hold rounds: a record waiting for a dependency to come back
	Yielding       prometheus.Gauge         // model calls held while the priority lane has lag (YIELD_TO_GROUP_ID)
	LagCheckErrors prometheus.Counter       // failed lag checks; each let its call through
	ReloadFailures *prometheus.CounterVec   // by step: check (load count unreadable), build (rebuild after a load failed); the worker kept the inventory it had
	InventoryAt    prometheus.Gauge         // unix time the inventory the worker serves was built
	// A dead worker exports nothing, so the lane-age alert goes silent with
	// it. The worker sets its lane's series at start, so its absence means
	// the worker is down or unscraped, not idle: TriageWorkerDown in
	// ops/alerts.yml, where its for: 2m is derived.
	LaneOldest *prometheus.GaugeVec // by lane: unix time the oldest fetched, unfinished record was written to the lane; 0 when none
	// LaneLag is read from the broker (kafka.GroupLag), so it counts the records
	// waiting even when the consumer fetches nothing and LaneOldest reads 0.
	LaneLag *prometheus.GaugeVec // by lane: records past the group's committed offset
}

// NewMetrics creates the metrics and registers them on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	// Model calls on CPU take seconds to minutes, so the default
	// sub-second buckets would put everything in the last one. shortcut:
	// roughly doubling, not measured; anything over 160 s, including model
	// calls near LLM_TIMEOUT's 330 s, lands in +Inf.
	slow := []float64{0.5, 1, 2, 5, 10, 20, 40, 80, 160}
	m := &Metrics{
		Records: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "triage_records_total", Help: "Input records by outcome."}, []string{"outcome"}),
		StaleSkips: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "triage_records_stale_total", Help: "Records older than the stored result, skipped before the model; also counted as skipped in triage_records_total."}),
		HandlerSeconds: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name: "triage_handler_seconds", Help: "Time to process one record.", Buckets: slow}),
		LLMSeconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "triage_llm_seconds", Help: "Model call latency by step, including the wait for a free slot.", Buckets: slow}, []string{"step"}),
		LLMWait: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name: "triage_llm_wait_seconds", Help: "Time a model call waited before it was sent: for a free slot, and in a yielding lane for the priority lane (see triage_llm_yielding).", Buckets: slow}),
		LLMErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "triage_llm_errors_total", Help: "Failed model calls by step."}, []string{"step"}),
		LLMTokens: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "triage_llm_tokens_total", Help: "Tokens reported by the model endpoint, by direction."}, []string{"direction"}),
		Repairs: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "triage_repairs_total", Help: "Extraction repair attempts after invalid output."}),
		Results: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "triage_results_total", Help: "Results by status and priority."}, []string{"status", "priority"}),
		SourceEvidence: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "triage_source_evidence_total", Help: "Advisory pages read for each result, by what makes each the vendor's own page (none when nothing does)."}, []string{"evidence"}),
		FetchFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "triage_fetch_failures_total", Help: "Advisory fetches that failed."}),
		BreakerOpen: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "triage_breaker_open", Help: "1 while the model is considered down."}),
		OnFallback: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "triage_model_fallback", Help: "1 while the worker calls the fallback model (LLM_FALLBACK_URL): chosen at start, or moved to when the main endpoint's breaker opened, until the worker restarts."}),
		Canaries: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "triage_model_canaries_total", Help: "Canary calls sent after a model server error, by whether the server answered."}, []string{"answered"}),
		VerifyFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "triage_verify_failures_total", Help: "Failed tries of the second extraction by reason, and verify steps that gave up (exhausted)."}, []string{"reason"}),
		Holds: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "triage_record_holds_total", Help: "Hold rounds: a record failed because a dependency was down and waits to be tried again."}),
		Yielding: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "triage_llm_yielding", Help: "Model calls held while the priority lane has lag."}),
		LagCheckErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "triage_lag_check_errors_total", Help: "Failed priority-lane lag checks; each let its model call through."}),
		ReloadFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "triage_inventory_reload_failures_total", Help: "Inventory reloads that failed, by step: check (the load count could not be read) or build (the rebuild after a load failed). The worker kept serving the inventory it had."}, []string{"step"}),
		InventoryAt: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "triage_inventory_loaded_timestamp_seconds", Help: "Unix time the inventory the worker serves was built."}),
		LaneOldest: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "triage_lane_oldest_record_timestamp_seconds", Help: "Unix time the oldest record the worker fetched from its lane and has not finished was written to the lane; 0 when none is waiting. Alert on its age."}, []string{"lane"}),
		LaneLag: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "triage_lane_lag_records", Help: "Records on the lane past the consumer group's committed offset (high watermark minus committed, summed over partitions), read from the broker every minute."}, []string{"lane"}),
	}
	reg.MustRegister(m.StaleSkips)
	reg.MustRegister(m.Records, m.HandlerSeconds, m.LLMSeconds, m.LLMWait, m.LLMErrors, m.LLMTokens, m.Repairs,
		m.Results, m.SourceEvidence, m.FetchFailures, m.BreakerOpen, m.OnFallback, m.Canaries, m.VerifyFailures, m.Holds, m.Yielding, m.LagCheckErrors, m.ReloadFailures, m.InventoryAt, m.LaneOldest, m.LaneLag)
	// increase() cannot see a series' first sample, so every value of the
	// labelled counters alerts read (ops/alerts.yml) is exported at 0 from
	// start; else the first dead letter or failed reload after a start would
	// not fire. The values are those kafka.Consumer and worker.Reloader use.
	for _, outcome := range []string{"ok", "skipped", "dlq"} {
		m.Records.WithLabelValues(outcome)
	}
	for _, step := range []string{"check", "build"} {
		m.ReloadFailures.WithLabelValues(step)
	}
	return m
}
