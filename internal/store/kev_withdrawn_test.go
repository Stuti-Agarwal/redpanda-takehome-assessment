// Integration test of the KEV withdrawn count in connect/streams/ingest_kev.yaml against real Postgres (skipped without TEST_DSN).
// A kev row the snapshot no longer lists is counted and named; a listed one is not, and a null cveID in the snapshot changes nothing.

package store

import (
	"context"
	"testing"
)

func TestKEVWithdrawn(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	count := streamSQL(t, "ingest_kev.yaml", "EXCEPT")
	for _, id := range []string{"CVE-2026-10001", "CVE-2026-10002", "CVE-2026-10003"} {
		if _, err := s.pool.Exec(ctx, `INSERT INTO kev (cve_id, entry) VALUES ($1, '{}')`, id); err != nil {
			t.Fatal(err)
		}
	}
	// What the branch's request_map sends: the snapshot's cveIDs, null where one is missing.
	var n int64
	var ids string
	if err := s.pool.QueryRow(ctx, count, `["CVE-2026-10001", null, "CVE-2026-10003", "CVE-2026-10004"]`).Scan(&n, &ids); err != nil {
		t.Fatal(err)
	}
	if n != 1 || ids != "CVE-2026-10002" {
		t.Fatalf("withdrawn %d (%q), want 1 (CVE-2026-10002)", n, ids)
	}
}
