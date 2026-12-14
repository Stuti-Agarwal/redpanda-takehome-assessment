-- The board with no filter lists every triage row newest first (store.List). The two indexes in 0001 lead with priority or status, so that listing sorted the whole table; this one serves it.

-- +goose Up
CREATE INDEX IF NOT EXISTS triage_updated ON triage (updated_at DESC);

-- +goose Down
DROP INDEX IF EXISTS triage_updated;
