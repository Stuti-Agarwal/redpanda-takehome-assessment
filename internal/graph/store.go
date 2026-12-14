// The graph in Postgres: Load replaces the rows of the sources it is given and deletes those of sources no longer listed, and three questions are answered by walking edges with recursive queries.
// BlastRadius: who runs a CVE's package. OpenCVEs: what is open in one repository. Dependents: what needs a package, through any number of hops.
// Walks over the fixed edge kinds carry their path and a depth limit; the dependency walk keeps a visited set instead, so diamonds and cycles cost nothing extra.

package graph

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// MaxDepth bounds every answer. The longest fixed path is four edges
// (vulnerability, package, image, service, repository); a dependent more
// than this many hops away is not listed. That leaves eight hops for
// package-to-package chains. shortcut: not measured, revisit if a real
// chain is cut.
const MaxDepth = 12

// queryTimeout bounds one graph query, so a database that stops answering
// cannot hold a worker's partition forever. shortcut: not measured, revisit
// if blast-radius walks time out on a healthy database.
const queryTimeout = 10 * time.Second

// Store reads and writes the nodes and edges tables.
type Store struct{ Pool *pgxpool.Pool }

// Open connects to the database.
func Open(ctx context.Context, dsn string) (*Store, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		// pgx can echo parts of the DSN.
		return nil, fmt.Errorf("open database pool: invalid database URL")
	}
	return &Store{Pool: pool}, nil
}

// loadLock serialises loads, so the orphan sweep of one never sees the
// nodes of another before their edges are committed. Any constant works;
// this one is "graph" in ASCII.
const loadLock = 0x6772617068

// Load replaces the rows of the sources in r, one transaction per source; a
// reader sees a source's old rows or its new ones, never half of each. Then,
// in one more transaction, it deletes the rows of every source not in r (r
// is the whole config: `scan all` carries forward the sources a run left
// out, so a missing one was dropped from the config), deletes the nodes no
// edge touches any more, replaces the lookup keys and counts the load in
// load_version, which tells the workers to read their files again. An r
// with no sources (no -graph) loads the lookup keys and leaves the graph
// alone. A failure stops the load; the sources already loaded stay loaded.
func (s *Store) Load(ctx context.Context, r Result, keys [][2]string) error {
	for _, snap := range r.Sources {
		nodes, edges := Build(Result{Sources: []Snapshot{snap}})
		if err := s.loadSource(ctx, snap.Name, nodes, edges); err != nil {
			return fmt.Errorf("load %s: %w", snap.Name, err)
		}
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }() // undoes an early return, a no-op after Commit; the error returned is the one that stopped it
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, loadLock); err != nil {
		return err
	}
	if len(r.Sources) > 0 {
		names := make([]string, len(r.Sources))
		for i, snap := range r.Sources {
			names[i] = snap.Name
		}
		if _, err := tx.Exec(ctx, `DELETE FROM edges WHERE source <> ALL($1::text[])`, names); err != nil {
			return fmt.Errorf("dropped sources: %w", err)
		}
	}
	// Unreachable by any walk; deleted so the table does not grow forever.
	if _, err := tx.Exec(ctx, `DELETE FROM nodes n
		WHERE NOT EXISTS (SELECT 1 FROM edges WHERE src = n.key) AND NOT EXISTS (SELECT 1 FROM edges WHERE dst = n.key)`); err != nil {
		return fmt.Errorf("orphan nodes: %w", err)
	}
	// DELETE, not TRUNCATE: TRUNCATE needs a stronger grant and locks out readers.
	if _, err := tx.Exec(ctx, `DELETE FROM inventory_keys`); err != nil {
		return err
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"inventory_keys"}, []string{"kind", "key"},
		pgx.CopyFromSlice(len(keys), func(i int) ([]any, error) { return []any{keys[i][0], keys[i][1]}, nil })); err != nil {
		return fmt.Errorf("load keys: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO load_version (version) VALUES (1)
		ON CONFLICT (one) DO UPDATE SET version = load_version.version + 1`); err != nil {
		return fmt.Errorf("count the load: %w", err)
	}
	return tx.Commit(ctx)
}

// loadSource replaces one source's edges. Nodes are shared between sources
// (a package two repositories pin), so they are upserted, never deleted here.
func (s *Store) loadSource(ctx context.Context, source string, nodes []Node, edges []Edge) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }() // undoes an early return, a no-op after Commit; the error returned is the one that stopped it
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, loadLock); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM edges WHERE source = $1`, source); err != nil {
		return err
	}
	attrs := func(b json.RawMessage) string {
		if len(b) == 0 {
			return "{}"
		}
		return string(b)
	}
	var key, kind, name, attr []string
	for _, n := range nodes {
		key, kind, name, attr = append(key, n.Key), append(kind, n.Kind), append(name, n.Name), append(attr, attrs(n.Attrs))
	}
	// COPY cannot upsert; one INSERT over arrays can.
	if _, err := tx.Exec(ctx, `INSERT INTO nodes (key, kind, name, attrs)
		SELECT k, ki, n, a::jsonb FROM unnest($1::text[], $2::text[], $3::text[], $4::text[]) AS u (k, ki, n, a)
		ON CONFLICT (key) DO UPDATE SET kind = EXCLUDED.kind, name = EXCLUDED.name, attrs = EXCLUDED.attrs`,
		key, kind, name, attr); err != nil {
		return fmt.Errorf("nodes: %w", err)
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"edges"}, []string{"src", "dst", "kind", "by", "scanned_at", "attrs", "source"},
		pgx.CopyFromSlice(len(edges), func(i int) ([]any, error) {
			e := edges[i]
			return []any{e.Src, e.Dst, e.Kind, e.By, e.ScannedAt, attrs(e.Attrs), source}, nil
		})); err != nil {
		return fmt.Errorf("edges: %w", err)
	}
	return tx.Commit(ctx)
}

// Version is the number of loads so far, 0 before the first.
func (s *Store) Version(ctx context.Context) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var v int64
	err := s.Pool.QueryRow(ctx, `SELECT coalesce((SELECT version FROM load_version), 0)`).Scan(&v)
	return v, err
}

// walk follows edges from $1: forward over the kinds in $2, backward over
// those in $3, at most $4 steps, never through a node already on the path.
// One row per path, with the edge that reached its last node. An edge two
// sources both hold is followed once, with the copy of the source first by
// name, as Build keeps it.
const walk = `
WITH RECURSIVE walk (key, path, depth, kind, by, scanned_at, attrs) AS (
    SELECT $1::text, ARRAY[$1::text], 0, '', '', NULL::timestamptz, '{}'::jsonb
  UNION ALL
    SELECT e.next, w.path || e.next, w.depth + 1, e.kind, e.by, e.scanned_at, e.attrs
    FROM walk w
    JOIN LATERAL (
        (SELECT DISTINCT ON (dst, kind, by) dst AS next, kind, by, scanned_at, attrs FROM edges
         WHERE src = w.key AND kind = ANY($2::text[]) ORDER BY dst, kind, by, source)
      UNION ALL
        (SELECT DISTINCT ON (src, kind, by) src, kind, by, scanned_at, attrs FROM edges
         WHERE dst = w.key AND kind = ANY($3::text[]) ORDER BY src, kind, by, source)
    ) e ON true
    WHERE w.depth < $4 AND e.next <> ALL (w.path)
)
SELECT w.path, w.kind, w.by, w.scanned_at, w.attrs, n.kind, n.name, n.attrs
FROM walk w JOIN nodes n ON n.key = w.key
WHERE w.depth > 0
ORDER BY w.depth, w.path, w.by`

// step is one row of a walk: the path so far and the edge that made its last hop.
type step struct {
	Path      []string
	Edge, By  string
	ScannedAt *time.Time
	EdgeAttrs []byte
	Kind      string // of the node reached
	Name      string
	NodeAttrs []byte
}

func (s *Store) walk(ctx context.Context, start string, forward, backward []string, depth int) ([]step, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	rows, err := s.Pool.Query(ctx, walk, start, forward, backward, depth)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (step, error) {
		var st step
		err := r.Scan(&st.Path, &st.Edge, &st.By, &st.ScannedAt, &st.EdgeAttrs, &st.Kind, &st.Name, &st.NodeAttrs)
		return st, err
	})
}

// Affected is one place a vulnerable package version is held: a manifest of
// a repository, or an image. Path explains it, from the vulnerability out.
type Affected struct {
	Repo     string   `json:"repo,omitempty"`
	Services []string `json:"services,omitempty"`
	Owner    string   `json:"owner,omitempty"`
	Image    string   `json:"image,omitempty"`
	// Asset is the inventory asset's name; Package and Version say what is pinned.
	Asset   string `json:"asset"`
	Package string `json:"package"`
	Version string `json:"version"`
	Direct  *bool  `json:"direct,omitempty"`
	// LinkedBy is what tied the vulnerability to this package version
	// ("osv:GHSA-...", "govulncheck"); ScannedAt is when the holder was scanned.
	LinkedBy  string    `json:"linked_by"`
	Fixed     string    `json:"fixed,omitempty"`
	ScannedAt time.Time `json:"scanned_at"`
	// Stale: the repository's last scan failed and this is the one before.
	Stale bool     `json:"stale,omitempty"`
	Path  []string `json:"path"`
}

// BlastRadius lists every holder of a package version the vulnerability
// affects, sorted by asset name. Nothing found is an empty list: the graph
// only knows what was scanned.
func (s *Store) BlastRadius(ctx context.Context, cveID string) ([]Affected, error) {
	steps, err := s.walk(ctx, VulnKey(cveID), []string{Affects, BuiltFrom}, []string{Declares, Includes, Contains, Runs, BuiltFrom}, MaxDepth)
	if err != nil {
		return nil, fmt.Errorf("blast radius %s: %w", cveID, err)
	}
	// Steps come shortest path first, so a holder is seen before the
	// repository or service above it.
	held := map[string]*Affected{} // by path up to the manifest or image
	linked := map[string]step{}    // package key -> its AFFECTS step
	var order []string
	for _, st := range steps {
		at := strings.Join(st.Path, "\x00")
		switch {
		case st.Edge == Affects:
			if _, ok := linked[st.Path[1]]; !ok {
				linked[st.Path[1]] = st
			}
		case held[at] != nil:
			// Two scanners tied the vulnerability to the package: same path twice.
		case st.Edge == Declares || st.Edge == Includes:
			var asset struct {
				Name, Package, Version string
				Direct                 *bool
			}
			if err := json.Unmarshal(st.EdgeAttrs, &asset); err != nil {
				return nil, fmt.Errorf("blast radius %s: edge to %s: %w", cveID, st.Path[len(st.Path)-1], err)
			}
			var fix struct{ Fixed string }
			if l, ok := linked[st.Path[1]]; ok {
				if err := json.Unmarshal(l.EdgeAttrs, &fix); err != nil {
					return nil, fmt.Errorf("blast radius %s: edge to %s: %w", cveID, st.Path[1], err)
				}
			}
			a := &Affected{Asset: asset.Name, Package: asset.Package, Version: asset.Version, Direct: asset.Direct,
				LinkedBy: linked[st.Path[1]].By, Fixed: fix.Fixed, Path: st.Path}
			if st.ScannedAt != nil {
				a.ScannedAt = st.ScannedAt.UTC()
			}
			if st.Kind == KindImage {
				a.Image = st.Name
			}
			held[at], order = a, append(order, at)
		default:
			// A repository or service above a holder: the holder's path is a prefix of this one.
			for prefix, a := range held {
				if !strings.HasPrefix(at, prefix+"\x00") {
					continue
				}
				switch st.Kind {
				case KindRepo:
					var repo struct {
						Owner string
						Stale bool
					}
					if err := json.Unmarshal(st.NodeAttrs, &repo); err != nil {
						return nil, fmt.Errorf("blast radius %s: repository %s: %w", cveID, st.Name, err)
					}
					if a.Repo == "" {
						a.Repo, a.Owner, a.Stale, a.Path = st.Name, repo.Owner, repo.Stale, st.Path
					}
				case KindService:
					a.Services = append(a.Services, st.Name)
					if len(st.Path) > len(a.Path) && a.Repo == "" {
						a.Path = st.Path
					}
				}
			}
		}
	}
	out := make([]Affected, 0, len(order))
	for _, at := range order {
		a := held[at]
		sort.Strings(a.Services)
		a.Services = compact(a.Services)
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Asset < out[j].Asset })
	return out, nil
}

func compact(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

// OpenCVE is one vulnerability that affects a package version a repository holds.
type OpenCVE struct {
	ID       string   `json:"id"`
	Package  string   `json:"package"`
	Version  string   `json:"version"`
	Fixed    string   `json:"fixed,omitempty"`
	LinkedBy string   `json:"linked_by"`
	Path     []string `json:"path"`
}

// OpenCVEs lists the vulnerabilities that affect what a repository pins in
// its manifests or runs in the images of its services, sorted.
func (s *Store) OpenCVEs(ctx context.Context, repo string) ([]OpenCVE, error) {
	steps, err := s.walk(ctx, "repo:"+repo, []string{Contains, Declares, Runs, Includes}, []string{BuiltFrom, Affects}, MaxDepth)
	if err != nil {
		return nil, fmt.Errorf("open CVEs of %s: %w", repo, err)
	}
	out := []OpenCVE{}
	seen := map[string]bool{}
	for _, st := range steps {
		if st.Edge != Affects || st.Kind != KindVuln {
			continue
		}
		pkg := st.Path[len(st.Path)-2]
		if seen[st.Name+"\x00"+pkg] {
			continue
		}
		seen[st.Name+"\x00"+pkg] = true
		var fix struct{ Fixed string }
		if err := json.Unmarshal(st.EdgeAttrs, &fix); err != nil {
			return nil, fmt.Errorf("open CVEs of %s: edge to %s: %w", repo, pkg, err)
		}
		// "pkg:<ecosystem>/<name>@<version>"; an npm name can hold "/" and "@".
		_, rest, _ := strings.Cut(pkg, "/")
		at := strings.LastIndex(rest, "@")
		if at < 0 {
			continue
		}
		name, version := rest[:at], rest[at+1:]
		out = append(out, OpenCVE{ID: st.Name, Package: name, Version: version, Fixed: fix.Fixed, LinkedBy: st.By, Path: st.Path})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID+out[i].Package+out[i].Version < out[j].ID+out[j].Package+out[j].Version
	})
	return out, nil
}

// dependents collects everything that needs $1, then returns the edges
// among that set. The walk keeps one row per package: UNION drops a package
// already found, so each is expanded once however many paths lead to it (a
// diamond) and a cycle ends by itself. Depth and the shortest path are
// worked out from the edges in Go.
const dependents = `
WITH RECURSIVE up (key) AS (
    SELECT $1::text
  UNION
    SELECT e.src FROM up JOIN edges e ON e.dst = up.key AND e.kind = 'DEPENDS_ON' AND ($2 = '' OR e.by = $2)
)
SELECT DISTINCT e.src, e.dst
FROM up JOIN edges e ON e.dst = up.key AND e.kind = 'DEPENDS_ON' AND ($2 = '' OR e.by = $2)
ORDER BY e.dst, e.src`

// Dependent is a package that needs the one asked about, directly
// (Depth 1) or through others; Path leads from it down to that package
// along the fewest hops.
type Dependent struct {
	Package string   `json:"package"`
	Depth   int      `json:"depth"`
	Path    []string `json:"path"`
}

// Dependents lists what depends on a package version (key as PackageKey
// builds it), nearest first. manifest narrows it to one lockfile's edges
// ("repo/path/poetry.lock"); empty means any.
func (s *Store) Dependents(ctx context.Context, pkg, manifest string) ([]Dependent, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	rows, err := s.Pool.Query(ctx, dependents, pkg, manifest)
	if err != nil {
		return nil, fmt.Errorf("dependents of %s: %w", pkg, err)
	}
	needs := map[string][]string{} // package -> the packages that need it, sorted
	if _, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (struct{}, error) {
		var src, dst string
		err := r.Scan(&src, &dst)
		needs[dst] = append(needs[dst], src)
		return struct{}{}, err
	}); err != nil {
		return nil, fmt.Errorf("dependents of %s: %w", pkg, err)
	}
	// Breadth first from pkg, so the first time a package is met is along
	// a shortest path. Deeper than MaxDepth is not listed.
	paths := map[string][]string{pkg: {pkg}}
	out := []Dependent{}
	for level := []string{pkg}; len(level) > 0 && len(paths[level[0]]) <= MaxDepth; {
		var next []string
		for _, at := range level {
			for _, from := range needs[at] {
				if paths[from] != nil {
					continue
				}
				paths[from] = append([]string{from}, paths[at]...)
				out = append(out, Dependent{Package: from, Depth: len(paths[from]) - 1, Path: paths[from]})
				next = append(next, from)
			}
		}
		level = next
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Depth != out[j].Depth {
			return out[i].Depth < out[j].Depth
		}
		return out[i].Package < out[j].Package
	})
	return out, nil
}
