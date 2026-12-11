# ADR-010: A separate sandbox OPA for validation and "simulate before approve"

* Status: accepted
* Date: 2026-12

## Context
Reviewers want to know what a policy change *would do* before it is live, and Rego must be validated without risking production.

## Decision
Run a second OPA (`opa-sandbox`, same mTLS setup, no published port) that is **only** used to compile and replay candidates.

* **validate**: load the active set + candidate into the sandbox; OPA's compile errors are returned to the requester as 400 with line numbers.
* **simulate**: replay the last *N* (≤ 500) audited `POLICY` decisions twice, baseline (active set) and candidate (replacing the policy being edited, or added), and report counts and up to 50 flips (`newly_allowed`, `newly_denied`).
* The sandbox client is built from its own URL and **never falls back to the live URL**; when unset, the feature is disabled and calls fail, rather than touching live OPA.
* A PostgreSQL advisory lock (key 7001) serialises sandbox use across API instances; the sandbox is re-synced to the active set before every run and restored afterwards (best effort: the next run re-syncs anyway).

## Alternatives considered
* **Evaluate in-process** (OPA WASM / Go library): no Java runtime for Rego without extra dependencies.
* **Temporary policy id in live OPA**: simple, but a bug or crash could leave a candidate live, which is the failure we must exclude.

## Consequences
* (+) Verified against a real OPA: a candidate allowing `write` flipped 4 audited denials while live decisions stayed unchanged.
* (−) Approximate (R8): the audit log does not store request `context`, so it replays as empty; ReBAC decisions are not replayed; the baseline is "now", not "as decided".
* (−) One more container and certificate SAN to operate.
