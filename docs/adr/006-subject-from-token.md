# ADR-006: Rebuild the subject from the token for non-privileged callers

* Status: accepted
* Date: 2026-12

## Context
`/authorize` accepts a `subject` document. If a normal user can send `{"id":"me","roles":["ADMIN"]}`, they will be told "allowed". We hit exactly this in testing.

## Decision
`ADMIN` and `AUTHZ_SERVICE` callers (trusted PDP clients, such as other services) may ask about any subject and supply it. Everyone else may only ask about
themselves (`subject.id` must equal their `preferred_username` or `sub`, otherwise 403) and the subject sent to OPA is **constructed from the verified token** (id, roles, department).
The same self-only rule applies to ReBAC `check` and `list-objects`, where a userset (`user:me#member`) is not "self".

## Consequences
* (+) A user cannot self-assert privileges or probe others' access. Covered by unit, integration and live tests.
* (−) Users cannot ask "what if I had role X?" themselves; simulation by admins covers that need.
* (−) A compromised `AUTHZ_SERVICE` credential can assert arbitrary subjects (threat actor F); that is inherent to a PDP that serves other services.
