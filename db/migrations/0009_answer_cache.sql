-- Model answers the worker replicas share (same package, breaking change, release-notes fix). A worker reads a row on a
-- miss in its own memory; Connect (sink_answers.yaml) writes each new answer from triage.answers. The key is a hash of
-- the model, the prompt version and the question, so a new model or prompt starts on new rows and old ones are never read.
-- shortcut: no row is ever deleted, so the table grows by one row per distinct question per model and prompt version;
-- when its size matters, delete the rows whose model or prompt_version is retired (the two columns below exist for that).
-- triage.answers keeps one record per key the same way; workers read only the table, so give the topic a retention.ms then.

-- +goose Up
CREATE TABLE IF NOT EXISTS answer_cache (
    kind           text NOT NULL CHECK (kind IN ('link', 'breaking', 'notes')),
    key            text NOT NULL,
    -- Already in key; stored so the rows of a retired model or prompt can be found and deleted.
    model          text NOT NULL,
    prompt_version text NOT NULL,
    value          jsonb NOT NULL,
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (kind, key)
);
GRANT SELECT, INSERT, UPDATE ON answer_cache TO connect_rw;
GRANT SELECT ON answer_cache TO worker_ro;

-- +goose Down
DROP TABLE IF EXISTS answer_cache;
