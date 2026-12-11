# ADR-009: Two-person rule through change requests

* Status: accepted
* Date: 2026-12

## Context
An access policy is the most security-sensitive configuration in the system. One compromised or careless admin should not be able to loosen it alone.

## Decision
No endpoint changes a policy directly. `POST/PUT/DELETE /policies` and `/policies/{id}/rollback` create a **change request** (HTTP 202) holding the proposed content.
A *different* admin approves or rejects it; the requester may only cancel. On approval the change is applied (policy row + new immutable version + OPA push) in one transaction.

* Identity comes from the verified token, not a request field.
* A request is bound to the `base_version` it was written against; if the policy has moved on, approval fails with **409** rather than overwrite a newer change.
* A request can be decided exactly once: the row is locked (`FOR UPDATE`) and its status checked.
* Rego is compile-checked against the whole active set (in the sandbox OPA, [ADR-010](010-sandbox-opa-for-simulation.md)) when the request is filed and again by live OPA at approval.
* Rollback appends a new version with an old version's content: history is never rewritten, and rollbacks need approval like any other change.
* `app.policy.two-person-rule=false` auto-approves (single-admin demos only).

## Consequences
* (+) A single stolen admin token cannot change policy. Tested (self-approve 403, double decision 409, stale base 409, OPA outage leaves PENDING).
* (−) Does not stop two colluding admins or one person with two accounts (R6). Demo accounts `admin`/`admin2` are an example of what *not* to share.
* (−) Slower emergency changes; a break-glass path is not implemented.
* (−) ReBAC tuples and schemas are **not** under the two-person rule (they are high-churn data, ADMIN-only and audited via checks); whether they should be is an open product question.
