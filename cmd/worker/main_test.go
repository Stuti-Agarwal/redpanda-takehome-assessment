// observeCall: a failed second extraction is counted by reason, and one that
// gave up is counted as exhausted.

package main

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"cvetriage/internal/ops"
	"cvetriage/internal/triage"
)

func TestObserveCallCountsVerifyFailures(t *testing.T) {
	reg := prometheus.NewRegistry()
	observe := observeCall(ops.NewMetrics(reg), slog.New(slog.NewTextHandler(io.Discard, nil)), 3)
	observe(triage.Call{Step: "verify", Outcome: triage.OutcomeVerifyFailed, Err: context.DeadlineExceeded, CVE: "CVE-2026-10001", Attempt: 1})
	observe(triage.Call{Step: "verify", Outcome: triage.OutcomeVerifyExhausted, Err: context.DeadlineExceeded, CVE: "CVE-2026-10001", Attempt: 3})
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, f := range families {
		if f.GetName() == "triage_verify_failures_total" {
			for _, m := range f.GetMetric() {
				got[m.GetLabel()[0].GetValue()] = m.GetCounter().GetValue()
			}
		}
	}
	if len(got) != 2 || got["timeout"] != 1 || got["exhausted"] != 1 {
		t.Errorf("triage_verify_failures_total = %v, want timeout 1 and exhausted 1", got)
	}
}
