// Integration test of the KEV rerun count in connect/streams/kev_reruns.yaml against real Postgres (skipped without TEST_DSN).
// A claimed rerun whose result has not landed counts as retrying until retriage's own claim refuses its next due send, then as stopped.
// A landed rerun, or a claim for a CVE with no stored row (an NVD refetch), is not counted.

package store

import (
	"context"
	"testing"
)

func TestKEVRerunsNotLanded(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	count := streamSQL(t, "kev_reruns.yaml", "kev_refetch")
	claim := retriageSQL(t, "INSERT INTO kev_refetch")

	for _, r := range []struct{ id, payload string }{
		{"CVE-2026-10001", `{"signals":{"kev":false}}`}, // rerun sent, not landed
		{"CVE-2026-10002", `{"signals":{"kev":false}}`}, // rerun sent every time it was due, never landed
		{"CVE-2026-10003", `{"signals":{"kev":true}}`},  // rerun landed
	} {
		if _, err := s.pool.Exec(ctx, `INSERT INTO triage (cve_id, priority, status, kev, input_hash, prompt_version, version, payload)
			VALUES ($1, 'P4', 'published', false, 'h', 'v', 7, $2::jsonb)`, r.id, r.payload); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"CVE-2026-10001", "CVE-2026-10003"} {
		if !claimed(t, s, claim, id, true) {
			t.Fatalf("%s: first rerun not claimed", id)
		}
	}
	if !claimed(t, s, claim, "CVE-2026-10004", false) { // NVD refetch, no stored row
		t.Fatal("refetch not claimed")
	}
	due := func() {
		t.Helper()
		if _, err := s.pool.Exec(ctx, `UPDATE kev_refetch SET next_at = now() WHERE cve_id = 'CVE-2026-10002'`); err != nil {
			t.Fatal(err)
		}
	}
	// Claim 10002 until retriage refuses a due send: that ends its round.
	sends := 0
	for ; claimed(t, s, claim, "CVE-2026-10002", true); sends++ {
		if sends > 100 {
			t.Fatal("retriage never stops a rerun")
		}
		due()
	}
	if sends == 0 {
		t.Fatal("10002: no rerun claimed")
	}

	read := func() (retrying, stopped int64) {
		t.Helper()
		if err := s.pool.QueryRow(ctx, count).Scan(&retrying, &stopped); err != nil {
			t.Fatal(err)
		}
		return
	}
	if r, st := read(); r != 1 || st != 1 {
		t.Fatalf("retrying %d, stopped %d; want 1 (10001) and 1 (10002, refused after %d sends)", r, st, sends)
	}
	// The last send is still waiting its turn: it may land, so it is not stopped yet.
	if _, err := s.pool.Exec(ctx, `UPDATE kev_refetch SET next_at = now() + interval '1 hour' WHERE cve_id = 'CVE-2026-10002'`); err != nil {
		t.Fatal(err)
	}
	if r, st := read(); r != 2 || st != 0 {
		t.Fatalf("last send not due yet: retrying %d, stopped %d; want 2 and 0", r, st)
	}
}
