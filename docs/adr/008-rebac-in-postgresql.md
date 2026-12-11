# ADR-008: Relationship-based access control in PostgreSQL, union-only rewrites

* Status: accepted
* Date: 2026-12

## Context
Some questions are about *relationships*, not attributes: "can Alice view this doc because it is in a folder her team can view?". Rego can model that only by loading all relationships into OPA as data.

## Decision
Implement a small Zanzibar-style engine in the API:

* Tuples `object#relation@subject` (subject is `type:id` or a userset `type:id#relation`) in PostgreSQL with a unique constraint and indexes for both traversal directions.
* Namespaces (schemas) define each relation as a **union** of `this` (direct tuples), `computed_userset` (implied relation on the same object) and `tuple_to_userset` (follow a relation to a parent object and check there). Schemas are validated on write.
* Operations: **check** (returns the proof path), **expand** (who has access, with the tree) and **list-objects**.
* Cycles are handled with a visited set; a **node budget (5 000)** and **depth limit (64)** bound work; list-objects has a candidate cap. Exceeding a limit is a 400, not a silent deny or hang.
* Every check is written to the audit chain (kind `REBAC`).

## Alternatives considered
* **OpenFGA / SpiceDB**: the right choice at scale; heavier to run and a second source of truth. The evaluator here is deliberately small enough to read and test.
* **Relationships as OPA data**: replication and consistency problems for tuples that change constantly.

## Consequences
* (+) Revocation is immediate (single database), no cache to invalidate.
* (+) Proof paths make answers explainable.
* (−) **No intersection or exclusion** ("viewer but not blocked"): union only, by design, to keep evaluation monotonic and simple. Adding negation needs careful semantics.
* (−) Evaluation is per-request graph walking; no precomputed closure or caching. Not benchmarked; list-objects is O(candidates).
* (−) No consistency tokens ("zookies"); reads see the latest committed state.
