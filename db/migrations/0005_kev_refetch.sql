-- Retry state of retriage's sends for a CVE added to KEV: the NVD fetch for one with no stored record, or the rerun of a stored one.
-- One row per CVE: sends made so far and when the next is due. The schedule itself is in connect/streams/retriage.yaml.

-- +goose Up
CREATE TABLE IF NOT EXISTS kev_refetch (
    cve_id   text PRIMARY KEY,
    attempts integer NOT NULL,
    next_at  timestamptz NOT NULL
);
GRANT SELECT, INSERT, UPDATE ON kev_refetch TO connect_rw;

-- +goose Down
DROP TABLE IF EXISTS kev_refetch;
