# Architecture Decision Records

Short records of the decisions that shape this system: context, decision, alternatives, and the trade-offs we accepted.
Residual risks they create are tracked in [../THREAT_MODEL.md](../THREAT_MODEL.md) (R-numbers).

| ADR | Decision |
|---|---|
| [001](001-use-opa-for-decisions.md) | OPA/Rego for RBAC + ABAC decisions, default-deny |
| [002](002-postgresql-as-source-of-truth.md) | PostgreSQL is the source of truth; OPA is a rebuildable cache |
| [003](003-fail-closed.md) | Fail closed: no decision means 503, never allow |
| [004](004-oidc-resource-server.md) | Keycloak/OIDC, RS256 only, API holds no signing secret |
| [005](005-mtls-to-opa.md) | Mutual TLS between API and OPA |
| [006](006-subject-from-token.md) | Non-privileged callers: subject rebuilt from the verified token |
| [007](007-hash-chained-audit-log.md) | Keyed hash-chained audit log + append-only trigger |
| [008](008-rebac-in-postgresql.md) | ReBAC engine in PostgreSQL, union-only rewrites |
| [009](009-two-person-rule.md) | Two-person rule via change requests |
| [010](010-sandbox-opa-for-simulation.md) | Separate sandbox OPA for validation and simulation |
| [011](011-rate-limiting.md) | Per-user token-bucket rate limiting, in-process |
| [012](012-interim-ui.md) | Plain-JS UI with sessionStorage tokens (interim) |

Format: *Status · Context · Decision · Alternatives · Consequences (+/−)*. To change a decision, add a new ADR that supersedes the old one rather than editing history.
