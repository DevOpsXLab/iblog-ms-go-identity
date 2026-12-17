-- +goose Up
-- Access control (the monolith's Guard): roles, their permissions, ABAC
-- policies and the audit log. users.roles holds role names.
CREATE TABLE permissions (
    code        TEXT PRIMARY KEY CHECK (code ~ '^[a-z0-9_]+\.[a-z0-9_]+$'),
    description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE roles (
    name        TEXT PRIMARY KEY CHECK (name ~ '^[a-z0-9_-]{2,64}$'),
    title       TEXT    NOT NULL DEFAULT '',
    description TEXT    NOT NULL DEFAULT '',
    is_system   BOOLEAN NOT NULL DEFAULT false,
    wildcard    BOOLEAN NOT NULL DEFAULT false
);

CREATE TABLE role_permissions (
    role TEXT NOT NULL REFERENCES roles (name) ON DELETE CASCADE,
    code TEXT NOT NULL REFERENCES permissions (code) ON DELETE CASCADE,
    PRIMARY KEY (role, code)
);

CREATE TABLE policies (
    id       UUID PRIMARY KEY,
    name     TEXT    NOT NULL,
    resource TEXT    NOT NULL,
    action   TEXT    NOT NULL,
    effect   TEXT    NOT NULL CHECK (effect IN ('allow', 'deny')),
    priority INT     NOT NULL DEFAULT 0,
    enabled  BOOLEAN NOT NULL DEFAULT true,
    roles    TEXT[]  NOT NULL DEFAULT '{}',
    root     JSONB
);

CREATE TABLE audit_events (
    id          UUID PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL,
    actor_id    BIGINT      NOT NULL DEFAULT 0,
    action      TEXT        NOT NULL,
    target      TEXT        NOT NULL DEFAULT '',
    success     BOOLEAN     NOT NULL DEFAULT true,
    ip          TEXT        NOT NULL DEFAULT '',
    user_agent  TEXT        NOT NULL DEFAULT '',
    metadata    JSONB       NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_events_at_idx ON audit_events (occurred_at DESC);
CREATE INDEX audit_events_actor_idx ON audit_events (actor_id, occurred_at DESC);

-- The monolith's seed (guardauth.Seed).
INSERT INTO roles (name, title, description, is_system, wildcard) VALUES
    ('super_admin', 'Super admin', 'Everything', true, true),
    ('admin', 'Admin', 'Runs the site', true, true),
    ('moderator', 'Moderator', 'Moderates posts and comments', true, false),
    ('user', 'User', 'Every signed-up account', true, false);

INSERT INTO permissions (code, description) VALUES
    ('app.access', 'use the API at all; deny policies on it close access by time or network'),
    ('post.create', 'publish posts'),
    ('post.read_draft', 'read anyone''s drafts and scheduled posts'),
    ('post.update', 'edit anyone''s posts'),
    ('post.delete', 'delete anyone''s posts'),
    ('comment.create', 'comment'),
    ('comment.update', 'edit anyone''s comments'),
    ('comment.delete', 'delete anyone''s comments'),
    ('comment.moderate', 'list all comments'),
    ('like.create', 'like posts'),
    ('bookmark.create', 'bookmark posts'),
    ('highlight.create', 'highlight passages'),
    ('highlight.delete', 'delete anyone''s highlights'),
    ('report.create', 'report posts, comments and users'),
    ('report.moderate', 'list and decide reports'),
    ('publication.create', 'create publications'),
    ('follow.create', 'follow users'),
    ('upload.create', 'upload images'),
    ('category.write', 'manage categories'),
    ('label.write', 'manage labels'),
    ('stats.read', 'read site stats'),
    ('user.read', 'list users'),
    ('user.ban', 'ban and suspend users'),
    ('audit.read', 'read the audit log'),
    ('user.write', 'create accounts, reset passwords, set user status and attributes'),
    ('role.read', 'list roles and users'' roles'),
    ('role.write', 'create and delete roles, grant and revoke permissions'),
    ('role.assign', 'assign and unassign users'' roles'),
    ('permission.read', 'list permissions'),
    ('permission.write', 'create permissions'),
    ('policy.read', 'list ABAC policies'),
    ('policy.write', 'create, edit and delete ABAC policies'),
    ('session.read', 'list users'' sessions'),
    ('session.revoke', 'revoke users'' sessions'),
    ('apikey.read', 'list users'' API keys'),
    ('apikey.revoke', 'revoke users'' API keys');

INSERT INTO role_permissions (role, code)
SELECT 'user', unnest(ARRAY['app.access', 'post.create', 'comment.create', 'like.create', 'bookmark.create',
    'follow.create', 'upload.create', 'highlight.create', 'report.create', 'publication.create']);
INSERT INTO role_permissions (role, code)
SELECT 'moderator', unnest(ARRAY['app.access', 'post.create', 'comment.create', 'like.create', 'bookmark.create',
    'follow.create', 'upload.create', 'highlight.create', 'highlight.delete', 'report.create', 'report.moderate',
    'publication.create', 'user.ban', 'post.read_draft', 'post.update', 'post.delete', 'comment.update',
    'comment.delete', 'comment.moderate', 'user.read', 'audit.read']);

INSERT INTO policies (id, name, resource, action, effect, priority, enabled, root)
SELECT gen_random_uuid(), x.name, x.resource, x.action, 'allow', 100, true,
       '{"operator":"and","conditions":[{"field":"resource.owner_id","operator":"eq","value":["$user.id"]}]}'::jsonb
FROM (VALUES
    ('authors read own drafts', 'post', 'read_draft'),
    ('authors edit own posts', 'post', 'update'),
    ('authors delete own posts', 'post', 'delete'),
    ('authors edit own comments', 'comment', 'update'),
    ('authors delete own comments', 'comment', 'delete'),
    ('readers delete own highlights', 'highlight', 'delete')
) AS x (name, resource, action);

-- +goose Down
DROP TABLE audit_events;
DROP TABLE policies;
DROP TABLE role_permissions;
DROP TABLE roles;
DROP TABLE permissions;
