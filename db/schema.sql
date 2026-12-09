-- Tables: triage (current state per CVE), triage_history, kev, connect_cursor; indexes on (priority, updated_at desc) and status.
-- Trigger that appends to triage_history whenever priority or status changes.
-- Roles connect_rw, worker_ro and api_ro with least-privilege grants; loaded by postgres on first start.

-- Current triage state, one row per CVE. Written only by the Connect sink.
CREATE TABLE IF NOT EXISTS triage (
    cve_id         text PRIMARY KEY CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    priority       text NOT NULL CHECK (priority IN ('P1', 'P2', 'P3', 'P4')),
    status         text NOT NULL CHECK (status IN ('published', 'review', 'extraction_failed', 'low_value')),
    confidence     double precision NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    kev            boolean NOT NULL DEFAULT false,
    input_hash     text NOT NULL,
    prompt_version text NOT NULL,
    -- Offset of the source record in cve.raw. It only increases per CVE, so
    -- the sink rejects any result older than the stored one.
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
CREATE OR REPLACE FUNCTION record_triage_change() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'INSERT' OR NEW.priority <> OLD.priority OR NEW.status <> OLD.status THEN
        INSERT INTO triage_history (cve_id, priority, status, reason, version)
        VALUES (NEW.cve_id, NEW.priority, NEW.status, NEW.payload ->> 'reason', NEW.version);
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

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
-- Roles are created without login here; the container entrypoint sets their
-- passwords from the environment so no credential lives in this file.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'connect_rw') THEN CREATE ROLE connect_rw; END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'worker_ro') THEN CREATE ROLE worker_ro; END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'api_ro') THEN CREATE ROLE api_ro; END IF;
END
$$;

GRANT SELECT, INSERT, UPDATE ON triage, kev, connect_cursor TO connect_rw;
-- The history trigger runs with the privileges of the role doing the upsert.
GRANT INSERT ON triage_history TO connect_rw;
GRANT SELECT ON triage, kev TO worker_ro;
GRANT SELECT ON triage, triage_history TO api_ro;
