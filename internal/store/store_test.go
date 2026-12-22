// Integration tests against real Postgres (skipped without TEST_DSN, which must be a role that can create schemas and roles; the tests work in their own schema).
// Sink upsert SQL, read from connect/streams/sink_results.yaml: an older version does not overwrite and is reported with the stored version, an equal or newer one does (except a non-KEV result over a KEV one of the same version while the kev table lists the CVE), the history trigger fires on a priority or status change, and updated_at is the database's time of the write.
// List filters, limit cap and the (updated_at, cve_id) page cursor; Get, History, Counts, Listed and Prior lookups.

package store

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"cvetriage/db"
)

// sinkSQL returns the upsert statement exactly as the Connect sink runs it,
// so this test cannot drift from the pipeline.
func sinkSQL(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../connect/streams/sink_results.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, after, found := strings.Cut(string(raw), "query: |\n")
	query, _, end := strings.Cut(after, "args_mapping:")
	if !found || !end || !strings.Contains(query, "INSERT INTO triage") {
		t.Fatalf("could not find the upsert query in sink_results.yaml")
	}
	return query
}

// testSchema keeps the tests' tables apart from any real ones, so pointing
// TEST_DSN at a database that holds triage data cannot wipe it.
const testSchema = "cvetriage_test"

func open(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("TEST_DSN")
	if dsn == "" {
		t.Skip("TEST_DSN is not set")
	}
	ctx := context.Background()
	// New is the production constructor; it is only checked for connecting.
	plain, err := New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	plain.Close()

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = testSchema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := &Store{pool: pool}
	t.Cleanup(s.Close)
	// The services' roles belong to the cluster (db/roles.sh creates them in
	// compose); the migration only grants to them.
	const setup = `DROP SCHEMA IF EXISTS ` + testSchema + ` CASCADE; CREATE SCHEMA ` + testSchema + `;
DO $$ DECLARE r text; BEGIN
  FOREACH r IN ARRAY ARRAY['connect_rw', 'worker_ro', 'api_ro'] LOOP
    -- The store and graph test binaries run at the same time and can both create a role between the check and the create.
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = r) THEN
      BEGIN EXECUTE format('CREATE ROLE %I', r); EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END;
    END IF;
  END LOOP;
END $$;`
	if _, err := pool.Exec(ctx, setup); err != nil {
		t.Fatalf("prepare schema: %v", err)
	}
	// The same files, applied the same way, as cmd/migrate: the tests run
	// against the schema production gets, not a copy of it.
	files, err := fs.Sub(db.Migrations, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	conn := stdlib.OpenDBFromPool(pool)
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	})
	p, err := goose.NewProvider(goose.DialectPostgres, conn, files)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Up(ctx); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}
	return s
}

// dbNow reads the database clock, the one the sink stamps updated_at with.
func dbNow(t *testing.T, s *Store) time.Time {
	t.Helper()
	var now time.Time
	if err := s.pool.QueryRow(context.Background(), `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	return now
}

// sink writes one result the way sink_results does: the same statement and
// the same eight arguments in the same order. It returns what the statement
// reports: whether it wrote, and the version stored before it ran.
func sink(t *testing.T, s *Store, query, id, priority, status string, version int64) (written bool, stored *int64) {
	t.Helper()
	payload := fmt.Sprintf(`{"cve_id":%q,"model":"m","reason":"kev_added","review_reason":"a check failed","extraction":{"product":"Acme Server"},"decision":{"priority":%q,"rationale":"v%d"}}`, id, priority, version)
	args := []any{id, priority, status, true, fmt.Sprintf("hash-%d", version), "v2", version, payload}
	if strings.Contains(query, "$9") {
		// A query that still stores the worker's time ($9) gets one an hour behind
		// the database, as a skewed worker or a late write would, so the
		// updated_at checks below fail on it instead of only on argument count.
		args = append(args, dbNow(t, s).Add(-time.Hour).Format(time.RFC3339))
	}
	err := s.pool.QueryRow(context.Background(), query, args...).Scan(&written, &stored)
	if err != nil {
		t.Fatalf("sink %s v%d: %v", id, version, err)
	}
	return written, stored
}

func TestSinkUpsertVersionGuard(t *testing.T) {
	s := open(t)
	q := sinkSQL(t)
	ctx := context.Background()
	const id = "CVE-2026-10001"
	rationale := func() string {
		t.Helper()
		d, err := s.Get(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return d.Priority + " " + d.Status + " " + d.Rationale
	}

	if written, stored := sink(t, s, q, id, "P2", "review", 10); !written || stored != nil {
		t.Errorf("first insert reported written=%v stored=%v", written, stored)
	}
	if got := rationale(); got != "P2 review v10" {
		t.Fatalf("insert: %s", got)
	}
	// A stale replay: not written, and reported with the version that blocked it.
	if written, stored := sink(t, s, q, id, "P4", "published", 9); written || stored == nil || *stored != 10 {
		t.Errorf("stale write reported written=%v stored=%v, want false and 10", written, stored)
	}
	if got := rationale(); got != "P2 review v10" {
		t.Errorf("an older version overwrote the row: %s", got)
	}
	if written, _ := sink(t, s, q, id, "P2", "published", 10); !written { // the same input, triaged again
		t.Error("an equal version was reported as skipped")
	}
	if got := rationale(); got != "P2 published v10" {
		t.Errorf("an equal version did not overwrite: %s", got)
	}
	sink(t, s, q, id, "P1", "published", 11)
	if got := rationale(); got != "P1 published v11" {
		t.Errorf("a newer version did not win: %s", got)
	}
	before := dbNow(t, s)
	sink(t, s, q, id, "P1", "published", 12) // nothing the history tracks changed

	d, err := s.Get(ctx, id)
	if err != nil || !d.KEV || d.ReviewReason != "a check failed" || d.Product != "Acme Server" || d.UpdatedAt.Before(before) || len(d.Payload) == 0 {
		t.Errorf("stored row: %+v, %v", d, err)
	}

	// One history row per change of priority or status, newest first; the
	// rejected write and the no-change write add none.
	history, err := s.History(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range history {
		got = append(got, c.Priority+" "+c.Status+" "+c.Reason)
	}
	want := "P1 published kev_added, P2 published kev_added, P2 review kev_added"
	if strings.Join(got, ", ") != want {
		t.Errorf("history: %s\nwant:    %s", strings.Join(got, ", "), want)
	}

	// The table's own constraints refuse what the sink's check lets through.
	for name, args := range map[string][]any{
		"bad id":       {"CVE-1", "P1", "published"},
		"bad priority": {"CVE-2026-10002", "P0", "published"},
		"bad status":   {"CVE-2026-10002", "P1", "done"},
	} {
		_, err := s.pool.Exec(ctx, q, append(args, false, "h", "v2", int64(1), `{}`)...)
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Two results of one record (one version): one decided before the CVE was
// added to KEV, one after. Whichever lands last, the KEV one is kept while the
// kev table lists the CVE; once its kev row is deleted, the non-KEV one writes.
func TestSinkKEVWinsTie(t *testing.T) {
	s := open(t)
	q := sinkSQL(t)
	ctx := context.Background()
	const id = "CVE-2026-10001"
	write := func(kev bool, priority string, version int64) bool {
		t.Helper()
		var written bool
		var stored *int64
		payload := fmt.Sprintf(`{"decision":{"priority":%q}}`, priority)
		if err := s.pool.QueryRow(ctx, q, id, priority, "published", kev, "h", "v2", version, payload).Scan(&written, &stored); err != nil {
			t.Fatal(err)
		}
		return written
	}
	row := func() string {
		t.Helper()
		var priority string
		var kev bool
		var version int64
		if err := s.pool.QueryRow(ctx, `SELECT priority, kev, version FROM triage WHERE cve_id = $1`, id).Scan(&priority, &kev, &version); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%s kev=%v v%d", priority, kev, version)
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO kev (cve_id, entry) VALUES ($1, '{}')`, id); err != nil {
		t.Fatal(err)
	}

	write(false, "P3", 7)
	if !write(true, "P1", 7) {
		t.Error("a KEV result did not replace a non-KEV one of the same version")
	}
	if write(false, "P3", 7) {
		t.Error("a non-KEV result replaced a KEV one of the same version")
	}
	if got := row(); got != "P1 kev=true v7" {
		t.Errorf("after the late non-KEV result: %s, want P1 kev=true v7", got)
	}
	if !write(true, "P2", 7) { // a KEV re-triage of the same record still writes
		t.Error("a KEV result of the same version was skipped")
	}
	// A newer record writes whatever it says; the guard only breaks ties.
	if !write(false, "P3", 8) {
		t.Error("a newer non-KEV result was skipped")
	}
	write(true, "P1", 8)
	// KEV entry withdrawn: a person deletes the kev row, then make retriage-all.
	if _, err := s.pool.Exec(ctx, `DELETE FROM kev WHERE cve_id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if !write(false, "P3", 8) {
		t.Error("with the kev row gone, a non-KEV result of the same version was skipped")
	}
	if got := row(); got != "P3 kev=false v8" {
		t.Errorf("after the withdrawal: %s, want P3 kev=false v8", got)
	}
}

func TestReads(t *testing.T) {
	s := open(t)
	q := sinkSQL(t)
	ctx := context.Background()
	sink(t, s, q, "CVE-2026-10001", "P1", "published", 1)
	// A poll from here must list the rows stored after it, whenever the
	// worker triaged them: a stalled sink or a DLQ replay stores late.
	mark := dbNow(t, s)
	sink(t, s, q, "CVE-2026-10002", "P1", "review", 1)
	sink(t, s, q, "CVE-2026-10003", "P2", "published", 1)

	for name, c := range map[string]struct {
		f    Filter
		want string
	}{
		"no filter, newest first": {Filter{}, "CVE-2026-10003 CVE-2026-10002 CVE-2026-10001"},
		"priority":                {Filter{Priority: "P1"}, "CVE-2026-10002 CVE-2026-10001"},
		"status":                  {Filter{Status: "published"}, "CVE-2026-10003 CVE-2026-10001"},
		"priority and status":     {Filter{Priority: "P1", Status: "published"}, "CVE-2026-10001"},
		"not priority":            {Filter{NotPriority: "P1"}, "CVE-2026-10003"},
		"since":                   {Filter{Since: mark}, "CVE-2026-10003 CVE-2026-10002"},
		// The next page down from a page whose last row was stored at mark.
		"before":   {Filter{Before: mark}, "CVE-2026-10001"},
		"limit":    {Filter{Limit: 1}, "CVE-2026-10003"},
		"no match": {Filter{Priority: "P4"}, ""},
		// The value is a bound parameter, so it is compared, never executed.
		"injection attempt": {Filter{Priority: "P1' OR '1'='1"}, ""},
	} {
		rows, err := s.List(ctx, c.f)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var ids []string
		for _, r := range rows {
			ids = append(ids, r.CVEID)
		}
		if got := strings.Join(ids, " "); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}

	// A limit of zero, a negative one and one above the cap all mean MaxLimit.
	_, err := s.pool.Exec(ctx, `INSERT INTO triage (cve_id, priority, status, input_hash, prompt_version, version, payload)
		SELECT 'CVE-2025-' || lpad(n::text, 5, '0'), 'P3', 'published', 'h', 'v2', 1, '{}' FROM generate_series(1, $1) n`, MaxLimit+50)
	if err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int{0, -1, MaxLimit + 1, 1 << 30} {
		if rows, err := s.List(ctx, Filter{Limit: limit}); err != nil || len(rows) != MaxLimit {
			t.Errorf("limit %d returned %d rows (err %v), want %d", limit, len(rows), err, MaxLimit)
		}
	}

	// A card names the assets not ruled out (affected "no" is left out) and the fix version.
	if _, err := s.pool.Exec(ctx, `INSERT INTO triage (cve_id, priority, status, input_hash, prompt_version, version, payload)
		VALUES ('CVE-2026-10009', 'P1', 'published', 'h', 'v2', 1, $1)`,
		`{"match":{"assets":[{"name":"billing","affected":"yes"},{"name":"search","affected":"no"},{"name":"edge","affected":"unknown"}]},"remediation":{"action":"bump","to":"1.2.4"}}`); err != nil {
		t.Fatal(err)
	}
	if rows, err := s.List(ctx, Filter{Priority: "P1", Limit: 1}); err != nil || len(rows) != 1 || strings.Join(rows[0].Assets, ",") != "billing,edge" || rows[0].FixTo != "1.2.4" {
		t.Errorf("newest P1 card %+v, %v; want CVE-2026-10009 with billing,edge and 1.2.4", rows, err)
	}

	if _, err := s.Get(ctx, "CVE-2026-99999"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get of a missing CVE: %v", err)
	}
	if h, err := s.History(ctx, "CVE-2026-99999"); err != nil || len(h) != 0 {
		t.Errorf("History of a missing CVE: %v, %v", h, err)
	}

	// The stored EPSS comes from the result's signals; 0 when it has none.
	if _, err := s.pool.Exec(ctx, `UPDATE triage SET payload = payload || '{"signals":{"epss":0.6}}' WHERE cve_id = 'CVE-2026-10002'`); err != nil {
		t.Fatal(err)
	}
	hash, prompt, model, priority, epss, err := s.Prior(ctx, "CVE-2026-10002")
	if err != nil || hash != "hash-1" || prompt != "v2" || model != "m" || priority != "P1" || epss != 0.6 {
		t.Errorf("Prior = %q %q %q %q %v, %v", hash, prompt, model, priority, epss, err)
	}
	if hash, prompt, model, priority, epss, err := s.Prior(ctx, "CVE-2026-99999"); err != nil || hash+prompt+model+priority != "" || epss != 0 {
		t.Errorf("Prior of a missing CVE = %q %q %q %q %v, %v", hash, prompt, model, priority, epss, err)
	}
	if v, err := s.Version(ctx, "CVE-2026-10002"); err != nil || v != 1 {
		t.Errorf("Version = %d, %v; want 1", v, err)
	}
	if v, err := s.Version(ctx, "CVE-2026-99999"); err != nil || v != 0 {
		t.Errorf("Version of a missing CVE = %d, %v; want 0", v, err)
	}

	if _, err := s.pool.Exec(ctx, `INSERT INTO kev (cve_id, entry) VALUES ('CVE-2026-10001', '{}')`); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]bool{"CVE-2026-10001": true, "CVE-2026-10002": false} {
		if got, err := s.Listed(ctx, id); err != nil || got != want {
			t.Errorf("Listed(%s) = %v, %v", id, got, err)
		}
	}
	if err := s.Ping(ctx); err != nil {
		t.Errorf("Ping: %v", err)
	}

	counts, err := s.Counts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprint(counts)
	for _, want := range []string{"{published 2 1 250 0 253}", "{review 1 0 0 0 1}"} { // 250 P3 rows from the limit check above
		if !strings.Contains(got, want) || len(counts) != 2 {
			t.Errorf("Counts = %s; want %s among 2 statuses", got, want)
		}
	}
}

// Rows stored in the same microsecond are paged by cve_id: a page ending in
// one of them leaves the others for the next page instead of skipping them.
func TestPageThroughTies(t *testing.T) {
	s := open(t)
	q := sinkSQL(t)
	ctx := context.Background()
	for _, id := range []string{"CVE-2026-10001", "CVE-2026-10002", "CVE-2026-10003"} {
		sink(t, s, q, id, "P2", "published", 1)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE triage SET updated_at = '2026-12-01T00:00:00.123456Z'`); err != nil {
		t.Fatal(err)
	}
	var got []string
	f := Filter{Limit: 1}
	for range 4 {
		rows, err := s.List(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 0 {
			break
		}
		got = append(got, rows[0].CVEID)
		f.Before, f.BeforeID = rows[0].UpdatedAt, rows[0].CVEID
	}
	if want := "CVE-2026-10003 CVE-2026-10002 CVE-2026-10001"; strings.Join(got, " ") != want {
		t.Errorf("pages: %s, want %s", strings.Join(got, " "), want)
	}
}

func TestNewDoesNotEchoTheDSN(t *testing.T) {
	_, err := New(context.Background(), "postgres://user:hunter2@:not-a-port/db")
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("err = %v", err)
	}
}

// The board with no filter lists the newest rows first. It reads them in
// index order (triage_updated_id) instead of sorting the whole table; the two
// older indexes lead with priority or status and cannot serve it.
func TestUnfilteredListUsesAnIndex(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // cleanup of a read-only test transaction: nothing to undo
	// Without this a near-empty table is cheaper to sort than to read by index.
	if _, err := tx.Exec(ctx, `SET LOCAL enable_sort = off`); err != nil {
		t.Fatal(err)
	}
	// List's own statement with the arguments it passes for an unfiltered board.
	rows, err := tx.Query(ctx, "EXPLAIN "+listQuery, "", "", time.Time{}, MaxLimit, nil, "", "")
	if err != nil {
		t.Fatal(err)
	}
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(line + "\n")
	}
	if rows.Err() != nil || strings.Contains(plan.String(), "Sort") || !strings.Contains(plan.String(), "triage_updated_id") {
		t.Errorf("plan (%v):\n%s", rows.Err(), plan.String())
	}
}

// Decide changes only a row in review, and the history trigger records the
// reviewer's reason; ignoring keeps the priority.
func TestDecide(t *testing.T) {
	s := open(t)
	q := sinkSQL(t)
	ctx := context.Background()
	sink(t, s, q, "CVE-2026-20001", "P3", "review", 1)
	sink(t, s, q, "CVE-2026-20002", "P4", "review", 1)
	sink(t, s, q, "CVE-2026-20003", "P2", "published", 1)

	if err := s.Decide(ctx, "CVE-2026-20001", "P2", "published", "Reviewer set P2"); err != nil {
		t.Fatal(err)
	}
	if err := s.Decide(ctx, "CVE-2026-20002", "", "low_value", "Reviewer ignored"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"CVE-2026-20001", "CVE-2026-20003", "CVE-2026-29999"} { // decided already, not in review, unknown
		if err := s.Decide(ctx, id, "P1", "published", "Reviewer set P1"); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v, want ErrNotFound", id, err)
		}
	}
	for id, want := range map[string]string{"CVE-2026-20001": "P2 published Reviewer set P2", "CVE-2026-20002": "P4 low_value Reviewer ignored", "CVE-2026-20003": "P2 published kev_added"} {
		d, err := s.Get(ctx, id)
		h, herr := s.History(ctx, id)
		if err != nil || herr != nil || len(h) == 0 {
			t.Fatalf("%s: %v %v", id, err, herr)
		}
		if got := d.Priority + " " + d.Status + " " + h[0].Reason; got != want {
			t.Errorf("%s: %s, want %s", id, got, want)
		}
	}
	d, _ := s.Get(ctx, "CVE-2026-20001")
	if !strings.Contains(string(d.Payload), `"decided_by": "reviewer"`) {
		t.Errorf("payload does not name the reviewer: %s", d.Payload)
	}
}
