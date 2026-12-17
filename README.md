# identity-service

Users, sign-in (argon2id, TOTP/backup codes), sessions (EdDSA access JWT + rotating refresh tokens), profile, account deletion and the purge saga.

```sh
go run ./cmd/migrate up
go run ./cmd/api      # gRPC :9090, HTTP :8080 (JWKS, health)
go run ./cmd/worker   # outbox relay + consumers
```

Env: `SERVICE_NAME`, `DB_DSN`, `REDIS_URL`, `KAFKA_BROKERS`, `JWT_PRIVATE_KEY` (Ed25519 PKCS#8 PEM), `MFA_KEY` (base64, 32 bytes). Produces `identity.user.v1`, `account.purge.v1`, `identity.purge.cmd.v1`, `notification.email.cmd.v1` (verify and reset links); consumes `identity.purge.cmd.v1`, `account.purge.v1`, `moderation.v1`, `content.post.v1`.


Layout is DDD: `internal/domain` (incl. `domain/shared/{ddd,errs}`), `internal/application`, `internal/infrastructure` (incl. `pgxx`, `kafkax`, `outbox`, `inbox`, ...), `internal/interfaces` (incl. `grpcx`), `internal/app` (incl. `boot`, `config`, `runx`). Contracts (`proto/` → `gen/`, `internal/infrastructure/topics`) come from the `contracts` repo via `contracts/scripts/sync-proto.sh`; do not edit those here.

Account security:

- **Email verification:** a link is mailed on register and on request. It works for 48 hours, once.
- **Password reset:** the link works for one hour, once. The answer is the same whether or not the address exists.
- **Rate limit:** at most 3 emails of each kind per user per hour.
- **Password change and reset:** both sign every session out. A change needs the current password and returns a fresh token pair. A reset leaves MFA on.
- **MFA (TOTP):**
  - Setup needs the password, then a code from the app to switch it on.
  - Switching it on returns 10 single-use backup codes.
  - Turning it off needs the password and a code. Regenerating backup codes needs a code.

## Sign-in protection

- 10 wrong passwords or MFA codes within 15 minutes lock the account for the rest of that window (`auth.locked`, which maps to 429).
  - Failures are counted per account, or per login name when no such account exists, so the lock does not reveal which accounts exist.
  - The counter lives in Redis. If Redis is down, the check fails open.
- Access tokens carry `ev` (email verified). content, engagement and publication refuse writes from unverified users while `REQUIRE_VERIFIED_EMAIL=true` (the default).
  - A token issued before verification picks up `ev` at the next refresh. `ACCESS_TTL` is 10 minutes by default.

## Access control (`AccessService`, the monolith's Guard)

- Roles hold permissions (`resource.action`). A wildcard role holds all of them.
- The system roles are `super_admin`, `admin`, `moderator` and `user`. Every account holds `user` implicitly.
- The caller's roles are read from the database, not from the token, so a role that is taken away stops working at once.
- ABAC policies are stored and edited here (`root` is the condition tree as JSON). The other services still enforce access by role (`admin`, `moderator`); they do not evaluate policies.
- The audit log records:
  - sign-ins (success and failure);
  - password changes;
  - role, permission and policy changes;
  - revoking all of a user's sessions.
- Migration `00004_access.sql` seeds the monolith's permissions, role grants and owner policies.

## Access policies

The worker publishes the enabled access policies (Guard's ABAC rules) to Redis every 30 seconds, under the key `identity:access_policies`. A policy change in the API publishes them immediately as well.

Every service that authorizes reads this key every 10 seconds (`infrastructure/accessrules`). It decides `resource.action` the way Guard did: the policies first, then the caller's permissions. The env attributes come from the gateway in `x-access-env`. A matching deny refuses the action even for the owner. A matching allow grants the action without the permission.
