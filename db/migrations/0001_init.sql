-- First version of the schema: triage (current state per CVE), triage_history and its trigger, kev, connect_cursor, and the grants for the three service roles.
-- Every statement is safe to run on a database the old first-start script already built, so adopting goose there records version 1 and changes nothing.
-- The roles themselves and their passwords are not here: they belong to the cluster, not the schema, and db/roles.sh creates them.

-- +goose Up
-- Current triage state, one row per CVE. Written only by the Connect sink.
CREATE TABLE IF NOT EXISTS triage (
    cve_id         text PRIMARY KEY CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    priority       text NOT NULL CHECK (priority IN ('P1', 'P2', 'P3', 'P4')),
    status         text NOT NULL CHECK (status IN ('published', 'review', 'extraction_failed', 'low_value')),
    confidence     double precision NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    kev            boolean NOT NULL DEFAULT false,
    input_hash     text NOT NULL,
    prompt_version text NOT NULL,
    -- Version of the source record (see enrich_route: its cve.raw timestamp
    -- in ms; an offset before December 2026). The sink rejects any result
    -- older than the stored one.
    version        bigint NOT NULL,
    payload        jsonb NOT NULL,
    updated_at     timestamptz NOT NULL DEFAULT now()
);

-- The board lists by priority, newest first; the review queue filters on status.
CREATE INDEX IF NOT EXISTS triage_priority_updated ON triage (priority, updated_at DESC);
CREATE INDEX IF NOT EXISTS triage_status_updated ON triage (status, updated_at DESC);

-- Every change of priority or status, for the per-CVE history view.
CREATE TABLE IF NOT EXISTS triage_history (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    cve_id     text NOT NULL,
    priority   text NOT NULL,
    status     text NOT NULL,
    reason     text,
    version    bigint NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS triage_history_cve ON triage_history (cve_id, changed_at DESC);

-- History is written by the database, not by a second pipeline, so it cannot
-- drift from the triage table or be skipped by a new writer.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION record_triage_change() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'INSERT' OR NEW.priority <> OLD.priority OR NEW.status <> OLD.status THEN
        INSERT INTO triage_history (cve_id, priority, status, reason, version)
        VALUES (NEW.cve_id, NEW.priority, NEW.status, NEW.payload ->> 'reason', NEW.version);
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

DROP TRIGGER IF EXISTS triage_change ON triage;
CREATE TRIGGER triage_change AFTER INSERT OR UPDATE ON triage
    FOR EACH ROW EXECUTE FUNCTION record_triage_change();

-- CISA Known Exploited Vulnerabilities. Upserted hourly by ingest_kev and read
-- both by Connect (as a cache) and by the worker when it applies the P1 rule.
CREATE TABLE IF NOT EXISTS kev (
    cve_id     text PRIMARY KEY,
    entry      text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Key/value store behind Connect's `sql` cache; holds the NVD poll cursor.
CREATE TABLE IF NOT EXISTS connect_cursor (
    key   text PRIMARY KEY,
    value text NOT NULL
);

-- First start: begin two hours back. Seeding the row here means a missing
-- cursor is never something the poller has to guess about.
INSERT INTO connect_cursor (key, value)
VALUES ('nvd_last_mod', to_char((now() AT TIME ZONE 'UTC') - interval '2 hours', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
ON CONFLICT (key) DO NOTHING;

-- Least privilege: only Connect writes; the Go services can only read.
-- Grants are versioned with the tables they name. The roles must already
-- exist (db/roles.sh); a missing role fails the migration loudly.
GRANT SELECT, INSERT, UPDATE ON triage, kev, connect_cursor TO connect_rw;
-- The history trigger runs with the privileges of the role doing the upsert.
GRANT INSERT ON triage_history TO connect_rw;
GRANT SELECT ON triage, kev TO worker_ro;
GRANT SELECT ON triage, triage_history TO api_ro;

-- +goose Down
DROP TABLE IF EXISTS triage_history, triage, kev, connect_cursor;
DROP FUNCTION IF EXISTS record_triage_change();
