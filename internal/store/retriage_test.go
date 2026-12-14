// Integration tests of retriage's SQL against real Postgres (skipped without TEST_DSN), read from connect/streams/retriage.yaml.
// The lookup sends a stored row back from its stored record and asks NVD only for a CVE with none; it keeps sending the row
// until the results sink stores a result with signals.kev true, the only write that sets the row's kev flag.
// The send backoff: 1, 2, 4, 8, 12 hours, then 1 hour again, and nothing while a send is not due; a rerun stops after one round.

package store

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// retriageSQL returns the query in retriage.yaml that contains marker,
// exactly as Connect runs it.
func retriageSQL(t *testing.T, marker string) string {
	t.Helper()
	return streamSQL(t, "retriage.yaml", marker)
}

// streamSQL returns the query in connect/streams/<stream> that contains
// marker, read from the parsed YAML.
func streamSQL(t *testing.T, stream, marker string) string {
	t.Helper()
	raw, err := os.ReadFile("../../connect/streams/" + stream)
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var found string
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			if q, ok := v["query"].(string); ok && strings.Contains(q, marker) {
				found = q
			}
			for _, c := range v {
				walk(c)
			}
		case []any:
			for _, c := range v {
				walk(c)
			}
		}
	}
	walk(doc)
	if found == "" {
		t.Fatalf("no query with %q in %s", marker, stream)
	}
	return found
}

func TestKEVRefetchBackoff(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	claim := retriageSQL(t, "INSERT INTO kev_refetch")
	const id = "CVE-2026-10001"

	var waits []float64
	for n := 1; n <= 11; n++ {
		// Time passes: the claimed fetch is due now.
		if _, err := s.pool.Exec(ctx, `UPDATE kev_refetch SET next_at = now()`); err != nil {
			t.Fatal(err)
		}
		var attempts int
		if err := s.pool.QueryRow(ctx, claim, id, "1h", false).Scan(&attempts); err != nil || attempts != n {
			t.Fatalf("claim %d: attempts %d, %v", n, attempts, err)
		}
		// The stored wait is half a poll short of the schedule (see retriage.yaml).
		var hours float64
		if err := s.pool.QueryRow(ctx, `SELECT extract(epoch FROM next_at - now()) / 3600 + 0.5 FROM kev_refetch WHERE cve_id = $1`, id).Scan(&hours); err != nil {
			t.Fatal(err)
		}
		waits = append(waits, math.Round(hours))
	}
	want := []float64{1, 2, 4, 8, 12, 1, 2, 4, 8, 12, 1}
	for i := range want {
		if waits[i] != want[i] {
			t.Fatalf("waits in hours: %v, want %v", waits, want)
		}
	}
	// Not due yet: no claim, so no NVD call.
	if claimed(t, s, claim, id, false) {
		t.Error("a fetch that is not due was claimed")
	}
}

// A rerun that never lands costs a model run per send, so it gets one round
// of the schedule (5 sends) and then stops, even when the next is due.
func TestKEVRerunStopsAfterOneRound(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	claim := retriageSQL(t, "INSERT INTO kev_refetch")
	const id = "CVE-2026-10001"
	for n := 1; n <= 6; n++ {
		if _, err := s.pool.Exec(ctx, `UPDATE kev_refetch SET next_at = now()`); err != nil {
			t.Fatal(err)
		}
		if got := claimed(t, s, claim, id, true); got != (n <= 5) {
			t.Fatalf("rerun send %d claimed %v, want %v", n, got, n <= 5)
		}
	}
}

func claimed(t *testing.T, s *Store, claim, id string, rerun bool) bool {
	t.Helper()
	rows, err := s.pool.Query(context.Background(), claim, id, "1h", rerun)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	return rows.Next()
}

func TestKEVLookupAndFlag(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	lookup := retriageSQL(t, "AS refetch")
	// The kev flag must come from a stored result, never from the send: a flag
	// set at enqueue says KEV while the stored priority was decided without it.
	if raw, err := os.ReadFile("../../connect/streams/retriage.yaml"); err != nil || strings.Contains(string(raw), "UPDATE triage") || strings.Contains(string(raw), "INSERT INTO triage") {
		t.Fatalf("retriage.yaml writes to triage (read error %v); only the results sink may", err)
	}
	const input = `{"id":"CVE-2026-10001","description":"A flaw.","version":7}`
	for _, r := range []struct {
		id      string
		kev     bool
		payload string
	}{
		{"CVE-2026-10001", false, `{"input":` + input + `}`}, // triaged before its KEV add
		{"CVE-2026-10002", false, `{}`},                      // a row from before results kept their input
		{"CVE-2026-10004", true, `{"input":` + input + `}`},  // already triaged with KEV
	} {
		if _, err := s.pool.Exec(ctx, `INSERT INTO triage (cve_id, priority, status, kev, input_hash, prompt_version, version, payload)
			VALUES ($1, 'P4', 'published', $2, 'h', 'v', 7, $3::jsonb)`, r.id, r.kev, r.payload); err != nil {
			t.Fatal(err)
		}
	}
	type answer struct {
		input   *string
		refetch *bool
	}
	ask := func(id, dateAdded string) answer {
		t.Helper()
		var a answer
		if err := s.pool.QueryRow(ctx, lookup, id, dateAdded, 14).Scan(&a.input, &a.refetch); err != nil {
			t.Fatal(err)
		}
		return a
	}
	// The database's own date, as the query compares against it.
	today, old := "", "2020-01-01"
	if err := s.pool.QueryRow(ctx, `SELECT current_date::text`).Scan(&today); err != nil {
		t.Fatal(err)
	}

	// A stored row: its record, whatever the date, and no NVD fetch.
	a := ask("CVE-2026-10001", old)
	var rec struct {
		ID      string `json:"id"`
		Version int64  `json:"version"`
	}
	if a.input == nil || json.Unmarshal([]byte(*a.input), &rec) != nil || rec.ID != "CVE-2026-10001" || rec.Version != 7 || (a.refetch != nil && *a.refetch) {
		t.Errorf("stored row: input %v, refetch %v", a.input, a.refetch)
	}
	// Sent but no result stored yet: the next KEV run sends it again.
	if a := ask("CVE-2026-10001", today); a.input == nil {
		t.Errorf("rerun not stored yet was not sent again: %+v", a)
	}
	// The re-triaged result, written by the sink's own SQL, ends it.
	q := sinkSQL(t)
	args := []any{"CVE-2026-10001", "P1", "review", true, "h2", "v", int64(7), `{"signals":{"kev":true}}`}
	if strings.Contains(q, "$9") { // a sink that still takes the worker's time
		args = append(args, time.Now().UTC().Format(time.RFC3339))
	}
	if _, err := s.pool.Exec(ctx, q, args...); err != nil {
		t.Fatal(err)
	}
	if a := ask("CVE-2026-10001", today); a.input != nil || (a.refetch != nil && *a.refetch) {
		t.Errorf("after the result was stored: %+v", a)
	}

	// No stored record: NVD, inside the window only.
	for _, c := range []struct {
		id, date string
		refetch  bool
	}{
		{"CVE-2026-10002", today, true},  // old row without its input
		{"CVE-2026-10002", old, false},   // past the window
		{"CVE-2026-10003", today, true},  // no row at all
		{"CVE-2026-10003", "", false},    // no date
		{"CVE-2026-10004", today, false}, // triaged with KEV already
	} {
		a := ask(c.id, c.date)
		if a.input != nil || (a.refetch != nil && *a.refetch) != c.refetch {
			t.Errorf("%s added %q: input %v, refetch %v, want refetch %v", c.id, c.date, a.input, a.refetch, c.refetch)
		}
	}
}
