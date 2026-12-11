# ADR-001: Use OPA (Rego) to make RBAC/ABAC decisions

* Status: accepted
* Date: 2026-12

## Context
Applications need a single place to answer "may X do Y to Z?". Hard-coding rules in each service scatters them,
makes them unreviewable as a set, and ties every rule change to a deploy.

## Decision
Express RBAC and ABAC as Rego policies evaluated by Open Policy Agent. The API forwards `{subject, resource, action,
context}` as `input` and reads `allow` plus a set of human-readable `reasons` from package `authz`. Policies are
**default-deny** (`default allow := false`); additional files in the package only add `allow` rules, so access is
granted if *any* rule matches.

## Alternatives considered
* **Rules in Java** (Spring method security): simplest, but policy changes need a release and cannot be simulated against history.
* **Casbin / Cedar / OpenFGA**: all viable. OPA won on ecosystem, a real test runner (`opa test` with coverage) and the ability to host *any* policy shape, which the simulation feature relies on. Relationship checks (ReBAC) are done separately, see [ADR-008](008-rebac-in-postgresql.md).

## Consequences
* (+) Policies are data: versioned, diffed, unit-tested (21 Rego tests, 100 % coverage), simulated.
* (+) `reasons` make decisions explainable.
* (−) Rego has a learning curve and sharp edges. Example found by our own tests: `input.a.dept == input.b.dept` is *true* when both are `null`, which silently granted access; `abac.rego` now requires a non-empty string.
* (−) Approved Rego is trusted code inside OPA (built-ins such as `http.send` are not restricted). See threat model R5.
* (−) Fixes to the bundled sample policies do **not** reach an existing database: the DB is the source of truth ([ADR-002](002-postgresql-as-source-of-truth.md)), so they ship as a new version through the normal two-person flow.
