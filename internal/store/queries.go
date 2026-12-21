// List, Get, History and Counts for the API, and Decide, its one write (a reviewer's call on a CVE in review), with parameterised SQL and a capped limit.
// Listed implements triage.KEV; Prior implements triage.Seen; Answer implements triage.Answers; Version is the worker's stale-record check.
// Maps rows to small structs; no business rules.

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrNotFound is returned when a CVE has no triage row.
var ErrNotFound = errors.New("not found")

// MaxLimit caps how many rows one List call returns. shortcut: not
// measured, revisit if API clients need more rows than this.
const MaxLimit = 200

// Filter narrows List. Zero values mean "no filter".
type Filter struct {
	Priority    string
	NotPriority string // leaves this priority out
	Status      string
	Since       time.Time
	// Before and BeforeID page back: the next page starts below the last
	// row's (updated_at, cve_id), so rows stored in the same microsecond are
	// split by cve_id instead of skipped.
	Before   time.Time
	BeforeID string
	Limit    int
}

// Summary is one row of the board.
type Summary struct {
	CVEID        string    `json:"cve_id"`
	Priority     string    `json:"priority"`
	Status       string    `json:"status"`
	KEV          bool      `json:"kev"`
	Product      string    `json:"product"`
	Rationale    string    `json:"rationale"`
	ReviewReason string    `json:"review_reason,omitempty"`
	Assets       []string  `json:"assets,omitempty"` // inventory assets not ruled out (affected yes or unknown)
	FixTo        string    `json:"fix_to,omitempty"` // the version the remediation moves to
	UpdatedAt    time.Time `json:"updated_at"`
}

// Detail is one CVE with its full result payload.
type Detail struct {
	Summary
	Payload json.RawMessage `json:"result"`
}

// Change is one entry in a CVE's priority history.
type Change struct {
	Priority  string    `json:"priority"`
	Status    string    `json:"status"`
	Reason    string    `json:"reason,omitempty"`
	ChangedAt time.Time `json:"changed_at"`
}

const summaryColumns = `cve_id, priority, status, kev,
	coalesce(payload #>> '{extraction,product}', ''),
	coalesce(payload #>> '{decision,rationale}', ''),
	coalesce(payload ->> 'review_reason', ''),
	jsonb_path_query_array(payload, '$.match.assets[*] ? (@.affected != "no").name'),
	coalesce(payload #>> '{remediation,to}', ''),
	updated_at`

// listQuery is List's statement: $1 priority, $2 status, $3 since, $4 limit,
// $5 and $6 the page cursor (updated_at, cve_id), $7 a priority to leave out.
const listQuery = `
		SELECT ` + summaryColumns + `
		FROM triage
		WHERE ($1 = '' OR priority = $1)
		  AND ($2 = '' OR status = $2)
		  AND updated_at >= $3
		  AND ($5::timestamptz IS NULL OR (updated_at, cve_id) < ($5, $6))
		  AND ($7 = '' OR priority <> $7)
		ORDER BY updated_at DESC, cve_id DESC
		LIMIT $4`

// List returns triage rows, newest first. Empty filter fields are ignored by
// the query itself, so there is one statement and no string building.
func (s *Store) List(ctx context.Context, f Filter) ([]Summary, error) {
	limit := f.Limit
	if limit <= 0 || limit > MaxLimit {
		limit = MaxLimit
	}
	var before any // nil: no upper bound
	if !f.Before.IsZero() {
		before = f.Before
	}
	rows, err := s.pool.Query(ctx, listQuery, f.Priority, f.Status, f.Since, limit, before, f.BeforeID, f.NotPriority)
	if err != nil {
		return nil, fmt.Errorf("list triage: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Summary, error) {
		var sm Summary
		err := row.Scan(&sm.CVEID, &sm.Priority, &sm.Status, &sm.KEV, &sm.Product, &sm.Rationale, &sm.ReviewReason, &sm.Assets, &sm.FixTo, &sm.UpdatedAt)
		return sm, err
	})
	if err != nil {
		return nil, fmt.Errorf("list triage: %w", err)
	}
	return out, nil
}

// StatusCount is how many triage rows hold one status, in total and per priority.
type StatusCount struct {
	Status                string
	P1, P2, P3, P4, Total int
}

// Counts returns every stored status with its row counts, from one GROUP BY,
// so the totals are not capped like List.
func (s *Store) Counts(ctx context.Context) ([]StatusCount, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT status,
		       count(*) FILTER (WHERE priority = 'P1'),
		       count(*) FILTER (WHERE priority = 'P2'),
		       count(*) FILTER (WHERE priority = 'P3'),
		       count(*) FILTER (WHERE priority = 'P4'),
		       count(*)
		FROM triage GROUP BY status`)
	if err != nil {
		return nil, fmt.Errorf("count triage: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (StatusCount, error) {
		var c StatusCount
		err := row.Scan(&c.Status, &c.P1, &c.P2, &c.P3, &c.P4, &c.Total)
		return c, err
	})
	if err != nil {
		return nil, fmt.Errorf("count triage: %w", err)
	}
	return out, nil
}

// Get returns one CVE or ErrNotFound.
func (s *Store) Get(ctx context.Context, id string) (Detail, error) {
	var d Detail
	err := s.pool.QueryRow(ctx, `SELECT `+summaryColumns+`, payload FROM triage WHERE cve_id = $1`, id).
		Scan(&d.CVEID, &d.Priority, &d.Status, &d.KEV, &d.Product, &d.Rationale, &d.ReviewReason, &d.Assets, &d.FixTo, &d.UpdatedAt, &d.Payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return Detail{}, ErrNotFound
	}
	if err != nil {
		return Detail{}, fmt.Errorf("get triage %s: %w", id, err)
	}
	return d, nil
}

// History returns a CVE's priority and status changes, newest first.
func (s *Store) History(ctx context.Context, id string) ([]Change, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT priority, status, coalesce(reason, ''), changed_at
		FROM triage_history WHERE cve_id = $1
		ORDER BY changed_at DESC LIMIT $2`, id, MaxLimit)
	if err != nil {
		return nil, fmt.Errorf("history %s: %w", id, err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Change, error) {
		var c Change
		err := row.Scan(&c.Priority, &c.Status, &c.Reason, &c.ChangedAt)
		return c, err
	})
	if err != nil {
		return nil, fmt.Errorf("history %s: %w", id, err)
	}
	return out, nil
}

// Decide records a reviewer's call on a CVE in review: priority, empty to
// keep the current one, and the new status. Only a row still in review
// changes, so a decision cannot override one the pipeline has since
// re-triaged; ErrNotFound when no such row. The history trigger logs it with
// reason. shortcut: a newer source record for the CVE re-triages it and
// replaces this decision (the sink's version guard): new evidence, new triage.
func (s *Store) Decide(ctx context.Context, id, priority, status, reason string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE triage SET
			priority = coalesce(nullif($2, ''), priority),
			status = $3,
			payload = payload || jsonb_build_object('reason', $4::text, 'status', $3::text,
				'decision', coalesce(payload -> 'decision', '{}') ||
					jsonb_build_object('priority', coalesce(nullif($2, ''), priority), 'decided_by', 'reviewer')),
			updated_at = now()
		WHERE cve_id = $1 AND status = 'review'`, id, priority, status, reason)
	if err != nil {
		return fmt.Errorf("decide %s: %w", id, err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// queryTimeout bounds the lookups the worker makes. Its context has no
// deadline of its own, so without this a database that stops answering
// would hold a partition forever. Ping uses it too, so a database too slow
// for a lookup counts as down. shortcut: not measured, revisit if a lookup
// on a healthy database comes near it.
const queryTimeout = 5 * time.Second

// Listed reports whether a CVE is on CISA's Known Exploited Vulnerabilities
// list. The pipeline calls this when it decides, so the P1 rule uses the
// table's current state rather than a flag stamped earlier in the flow.
func (s *Store) Listed(ctx context.Context, id string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var ok bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM kev WHERE cve_id = $1)`, id).Scan(&ok); err != nil {
		return false, fmt.Errorf("kev lookup %s: %w", id, err)
	}
	return ok, nil
}

// Prior returns what is stored for a CVE from its last triage, or empty
// strings and 0 when there is none. The model is read from the payload; a row
// without one gives "", which matches no model and so is triaged again. The
// EPSS is the stored signals.epss, 0 when there is none.
func (s *Store) Prior(ctx context.Context, id string) (inputHash, promptVersion, model, priority string, epss float64, err error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	err = s.pool.QueryRow(ctx, `SELECT input_hash, prompt_version, coalesce(payload->>'model', ''), priority,
		coalesce((payload -> 'signals' ->> 'epss')::float8, 0)
		FROM triage WHERE cve_id = $1`, id).Scan(&inputHash, &promptVersion, &model, &priority, &epss)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", "", "", 0, nil
	}
	if err != nil {
		return "", "", "", "", 0, fmt.Errorf("prior lookup %s: %w", id, err)
	}
	return inputHash, promptVersion, model, priority, epss, nil
}

// Version returns the stored result's version for a CVE, or 0 when there is
// none. Versions are never negative, so 0 is older than any record.
func (s *Store) Version(ctx context.Context, id string) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var v int64
	err := s.pool.QueryRow(ctx, `SELECT version FROM triage WHERE cve_id = $1`, id).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("version lookup %s: %w", id, err)
	}
	return v, nil
}

// Answer implements triage.Answers: the cached model answer for kind and key
// (answer_cache, written by connect/streams/sink_answers.yaml), or nil when
// there is none.
func (s *Store) Answer(ctx context.Context, kind, key string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var v []byte
	err := s.pool.QueryRow(ctx, `SELECT value FROM answer_cache WHERE kind = $1 AND key = $2`, kind, key).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("answer lookup %s %s: %w", kind, key, err)
	}
	return v, nil
}
