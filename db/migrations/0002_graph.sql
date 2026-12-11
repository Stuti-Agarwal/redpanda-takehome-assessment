-- The dependency graph `scan all` builds (nodes, edges) and the keys Connect looks a CVE record up by (inventory_keys).
-- Plain tables walked with recursive queries; no graph database. `scan load` replaces all three in one transaction.

-- +goose Up
CREATE TABLE IF NOT EXISTS nodes (
    key   text PRIMARY KEY,          -- "<kind prefix>:<identity>", e.g. pkg:go/golang.org/x/text@0.3.5
    kind  text NOT NULL,             -- repo, service, manifest, package, image, vulnerability, symbol
    name  text NOT NULL,
    attrs jsonb NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS edges (
    src        text NOT NULL REFERENCES nodes (key) ON DELETE CASCADE,
    dst        text NOT NULL REFERENCES nodes (key) ON DELETE CASCADE,
    kind       text NOT NULL,        -- CONTAINS, DECLARES, DEPENDS_ON, INCLUDES, AFFECTS, CALLS, RUNS, BUILT_FROM
    by         text NOT NULL,        -- what established it: a manifest, "syft", "osv:<id>", "govulncheck", "config"
    scanned_at timestamptz NOT NULL,
    attrs      jsonb NOT NULL DEFAULT '{}',
    PRIMARY KEY (src, kind, dst, by)
);
-- Walks go both ways; the primary key serves src -> dst. All four columns,
-- so a backward walk reads the index alone.
CREATE INDEX IF NOT EXISTS edges_dst ON edges (dst, kind, by, src);

-- One row per name a CVE record can match: kind is vendor, product, stem or cve.
CREATE TABLE IF NOT EXISTS inventory_keys (
    kind text NOT NULL,
    key  text NOT NULL,
    PRIMARY KEY (kind, key)
);

-- connect_rw is the one role that writes data; `scan load` uses it.
GRANT SELECT, INSERT, DELETE ON nodes, edges, inventory_keys TO connect_rw;
-- The worker asks for blast radii; the API reads them from the stored result.
GRANT SELECT ON nodes, edges TO worker_ro;

-- +goose Down
DROP TABLE IF EXISTS edges, nodes, inventory_keys;
