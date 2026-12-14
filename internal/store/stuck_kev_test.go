// Integration test of the stuck-KEV query in scripts/drills.sh against real Postgres (skipped without TEST_DSN).
// A row whose kev column retriage set while its stored result still says signals.kev false is listed;
// a row whose rerun landed, or that never was on the KEV list, is not.

package store

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestStuckKEVQuery(t *testing.T) {
	raw, err := os.ReadFile("../../scripts/drills.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, found := strings.Cut(string(raw), "\nstuck_kev=\"")
	query, _, end := strings.Cut(rest, "\"\n")
	if !found || !end {
		t.Fatal("no stuck_kev=\"...\" line in drills.sh")
	}

	s := open(t)
	ctx := context.Background()
	for _, r := range []struct {
		id      string
		kev     bool
		payload string
	}{
		{"CVE-2026-10001", true, `{"signals":{"kev":false}}`}, // rerun sent, result never stored
		{"CVE-2026-10002", true, `{}`},                        // same, from a result with no signals
		{"CVE-2026-10003", true, `{"signals":{"kev":true}}`},  // rerun landed
		{"CVE-2026-10004", false, `{"signals":{"kev":false}}`},
	} {
		if _, err := s.pool.Exec(ctx, `INSERT INTO triage (cve_id, priority, status, kev, input_hash, prompt_version, version, payload)
			VALUES ($1, 'P4', 'published', $2, 'h', 'v', 7, $3::jsonb)`, r.id, r.kev, r.payload); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := s.pool.Query(ctx, query)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		got = append(got, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"CVE-2026-10001", "CVE-2026-10002"}; !slices.Equal(got, want) {
		t.Fatalf("stuck KEV rows %v, want %v", got, want)
	}
}
