-- +goose Up
CREATE TABLE users (
    id                BIGSERIAL PRIMARY KEY,
    username          TEXT        NOT NULL,
    email             TEXT        NOT NULL,
    email_verified_at TIMESTAMPTZ,
    password_hash     TEXT        NOT NULL,
    display_name      TEXT        NOT NULL DEFAULT '',
    bio               TEXT        NOT NULL DEFAULT '',
    avatar_url        TEXT        NOT NULL DEFAULT '',
    roles             TEXT[]      NOT NULL DEFAULT '{}',
    -- Post id in the content context; no FK across services.
    pinned_post_id    BIGINT      NOT NULL DEFAULT 0,
    deleted_at        TIMESTAMPTZ, -- deletion requested; purged after the grace period
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    version           BIGINT      NOT NULL DEFAULT 1
);
CREATE UNIQUE INDEX users_username_lower_key ON users (lower(username));
CREATE UNIQUE INDEX users_email_lower_key ON users (lower(email));

-- Refresh-token sessions. Only the SHA-256 of the token is stored.
CREATE TABLE sessions (
    id         UUID PRIMARY KEY,
    user_id    BIGINT      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash BYTEA       NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX sessions_user_idx ON sessions (user_id) WHERE revoked_at IS NULL;

-- TOTP. secret is AES-GCM sealed with MFA_KEY.
CREATE TABLE user_mfa (
    user_id    BIGINT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    secret     BYTEA       NOT NULL,
    enabled_at TIMESTAMPTZ,
    last_step  BIGINT      NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Single-use recovery codes, stored as SHA-256 hashes.
CREATE TABLE user_backup_codes (
    user_id   BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash TEXT   NOT NULL,
    used_at   TIMESTAMPTZ,
    PRIMARY KEY (user_id, code_hash)
);

-- Account purge saga state.
CREATE TABLE purge_sagas (
    user_id      BIGINT PRIMARY KEY,
    participants TEXT[]      NOT NULL,
    done         TEXT[]      NOT NULL DEFAULT '{}',
    started_at   TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ
);

CREATE TABLE outbox (
    id           UUID PRIMARY KEY,
    topic        TEXT        NOT NULL,
    key          TEXT        NOT NULL,
    payload      BYTEA       NOT NULL,
    event_type   TEXT        NOT NULL,
    trace_parent TEXT        NOT NULL DEFAULT '',
    available_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX outbox_available_idx ON outbox (available_at);

CREATE TABLE processed_events (
    consumer     TEXT        NOT NULL,
    event_id     TEXT        NOT NULL,
    processed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (consumer, event_id)
);

-- +goose Down
DROP TABLE processed_events;
DROP TABLE outbox;
DROP TABLE purge_sagas;
DROP TABLE user_backup_codes;
DROP TABLE user_mfa;
DROP TABLE sessions;
DROP TABLE users;
