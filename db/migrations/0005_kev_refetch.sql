-- Retry state of the NVD fetch that retriage makes for a CVE added to KEV with no stored record to re-triage from.
-- One row per CVE: fetches made so far and when the next is due. The schedule itself is in connect/streams/retriage.yaml.
-- retriage also sets triage.kev on a stored row it sends back to the worker, so the sink is no longer the only writer of that table.

-- +goose Up
CREATE TABLE IF NOT EXISTS kev_refetch (
    cve_id   text PRIMARY KEY,
    attempts integer NOT NULL,
    next_at  timestamptz NOT NULL
);
GRANT SELECT, INSERT, UPDATE ON kev_refetch TO connect_rw;

-- +goose Down
DROP TABLE IF EXISTS kev_refetch;
