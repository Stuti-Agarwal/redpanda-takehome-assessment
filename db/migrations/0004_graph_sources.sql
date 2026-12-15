-- Each edge now records the source (repository) whose scan made it, so `scan load` can replace one source's rows and leave the others.
-- load_version counts loads; a worker compares it before each record and reloads its files when it moved.

-- +goose Up
-- The graph is derived data that `scan load` writes in full on every stack
-- start, so the old rows are dropped rather than given a made-up source.
DELETE FROM edges;
DELETE FROM nodes;
-- Part of the key: two sources can hold the same edge (an image both run,
-- a CVE that affects a package both pin), and each keeps its own copy.
ALTER TABLE edges ADD COLUMN source text NOT NULL;
ALTER TABLE edges DROP CONSTRAINT edges_pkey, ADD PRIMARY KEY (src, kind, dst, by, source);
-- For the per-source delete.
CREATE INDEX IF NOT EXISTS edges_source ON edges (source);
-- connect_rw may now update a node in place (a repository's stale mark).
GRANT UPDATE ON nodes TO connect_rw;

CREATE TABLE IF NOT EXISTS load_version (
    one     boolean PRIMARY KEY DEFAULT true CHECK (one), -- a single row
    version bigint NOT NULL
);
GRANT SELECT, INSERT, UPDATE ON load_version TO connect_rw;
GRANT SELECT ON load_version TO worker_ro;

-- +goose Down
DROP TABLE IF EXISTS load_version;
REVOKE UPDATE ON nodes FROM connect_rw;
DROP INDEX IF EXISTS edges_source;
DELETE FROM edges;
ALTER TABLE edges DROP CONSTRAINT edges_pkey, ADD PRIMARY KEY (src, kind, dst, by);
ALTER TABLE edges DROP COLUMN source;
