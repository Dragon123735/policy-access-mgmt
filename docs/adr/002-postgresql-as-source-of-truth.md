# ADR-002: PostgreSQL is the source of truth; OPA is a rebuildable cache

* Status: accepted
* Date: 2026-12

## Context
OPA holds pushed policies in memory and forgets them on restart. We also need history, uniqueness, transactions and backups.

## Decision
Policies, versions, change requests, ReBAC schemas/tuples and the audit chain live in PostgreSQL 15 (schema owned by Flyway,
`ddl-auto: none`). Applying a change writes the DB (policy row **and** immutable version row) and then pushes to OPA **inside the
same transaction**. If OPA rejects the Rego or is unreachable, the exception rolls the DB back. On startup the app re-pushes every stored policy.

## Alternatives considered
* **OPA bundles from object storage**: good at scale, but no transactional link to approvals/versions and a second system to run.
* **Outbox + reconciler**: closes the gap below; more moving parts than this iteration justified.

## Consequences
* (+) Invalid Rego can never become the stored "active" policy.
* (+) Restarting OPA is harmless.
* (−) **Not atomic.** If the DB commit fails *after* OPA accepted the push, OPA is briefly ahead of the DB until the next startup sync (threat model R11). A direct DB edit is not pushed to OPA until restart.
* (−) Hibernate maps `jsonb` columns; canonicalisation is needed wherever JSON is hashed ([ADR-007](007-hash-chained-audit-log.md)).
