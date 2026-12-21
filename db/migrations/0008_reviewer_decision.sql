-- A reviewer decides a CVE in review from the web page (POST /cve/{id}/decide): the API sets its priority and status.
-- api_ro gets UPDATE on only the four columns that write touches, and INSERT on triage_history because the history trigger runs as the updating role, as it does for connect_rw.

-- +goose Up
GRANT UPDATE (priority, status, payload, updated_at) ON triage TO api_ro;
GRANT INSERT ON triage_history TO api_ro;

-- +goose Down
REVOKE INSERT ON triage_history FROM api_ro;
REVOKE UPDATE (priority, status, payload, updated_at) ON triage FROM api_ro;
