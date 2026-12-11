-- Drops triage.confidence: the weighted score it held is gone, replaced by named checks.
-- Why a result needs review, and which checks failed, are in the payload (review_reason, failed_checks).
-- Down adds the column back empty and nullable; the old scores are not recoverable.

-- +goose Up
ALTER TABLE triage DROP COLUMN IF EXISTS confidence;

-- +goose Down
ALTER TABLE triage ADD COLUMN IF NOT EXISTS confidence double precision CHECK (confidence BETWEEN 0 AND 1);
