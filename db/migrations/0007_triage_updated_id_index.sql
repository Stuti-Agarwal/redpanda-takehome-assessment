-- store.List orders by (updated_at DESC, cve_id DESC), its page cursor, so the unfiltered board reads this index in order
-- with no sort step. It leads with updated_at, so it serves everything 0006's index did, which is dropped.

-- +goose Up
CREATE INDEX IF NOT EXISTS triage_updated_id ON triage (updated_at DESC, cve_id DESC);
DROP INDEX IF EXISTS triage_updated;

-- +goose Down
CREATE INDEX IF NOT EXISTS triage_updated ON triage (updated_at DESC);
DROP INDEX IF EXISTS triage_updated_id;
