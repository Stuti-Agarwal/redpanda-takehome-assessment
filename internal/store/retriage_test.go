// Integration tests of retriage's SQL against real Postgres (skipped without TEST_DSN), read from connect/streams/retriage.yaml.
// The lookup sends a stored row back from its stored record and asks NVD only for a CVE with none; the flag write ends the first.
// The NVD fetch backoff: 1, 2, 4, 8, 12 hours, then 1 hour again, and nothing while a fetch is not due.

package store

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"
)

// retriageSQL returns the query in retriage.yaml that contains marker,
// exactly as Connect runs it.
func retriageSQL(t *testing.T, marker string) string {
	t.Helper()
	raw, err := os.ReadFile("../../connect/streams/retriage.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, block := range strings.Split(string(raw), "query: |\n")[1:] {
		query, _, _ := strings.Cut(block, "args_mapping:")
		if strings.Contains(query, marker) {
			return query
		}
	}
	t.Fatalf("no query with %q in retriage.yaml", marker)
	return ""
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
		if err := s.pool.QueryRow(ctx, claim, id, "1h").Scan(&attempts); err != nil || attempts != n {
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
	rows, err := s.pool.Query(ctx, claim, id, "1h")
	if err != nil {
		t.Fatal(err)
	}
	if rows.Next() {
		t.Error("a fetch that is not due was claimed")
	}
	rows.Close()
}

func TestKEVLookupAndFlag(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	lookup := retriageSQL(t, "AS refetch")
	flag := retriageSQL(t, "UPDATE triage SET kev")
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
	// The flag ends it: the next KEV run finds nothing to do.
	if _, err := s.pool.Exec(ctx, flag, "CVE-2026-10001"); err != nil {
		t.Fatal(err)
	}
	if a := ask("CVE-2026-10001", today); a.input != nil || (a.refetch != nil && *a.refetch) {
		t.Errorf("after the flag: %+v", a)
	}
	var kev bool
	if err := s.pool.QueryRow(ctx, `SELECT kev FROM triage WHERE cve_id = 'CVE-2026-10001'`).Scan(&kev); err != nil || !kev {
		t.Errorf("flag not set: %v %v", kev, err)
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
