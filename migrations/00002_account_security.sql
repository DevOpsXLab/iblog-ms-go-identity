-- +goose Up
-- Single-use email tokens (verify address, reset password); only hashes.
CREATE TABLE action_tokens (
    hash       BYTEA PRIMARY KEY,
    user_id    BIGINT      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    purpose    TEXT        NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX action_tokens_user_idx ON action_tokens (user_id, purpose, created_at);

-- +goose Down
DROP TABLE action_tokens;
