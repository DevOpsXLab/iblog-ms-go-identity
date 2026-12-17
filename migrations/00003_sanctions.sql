-- +goose Up
-- Projection of moderation.v1: who may not sign in. at is the Kafka record
-- time of the event that wrote the row, so a late redelivery never undoes a
-- newer ban or lift.
CREATE TABLE sanctions (
    user_id bigint PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    active  boolean     NOT NULL,
    until   timestamptz,
    at      timestamptz NOT NULL
);

-- +goose Down
DROP TABLE sanctions;
