# ADR-003: Fail closed

* Status: accepted
* Date: 2026-12

## Context
An authorization service sits on the critical path. When it cannot decide (OPA down, timeout, malformed answer, audit write failure), callers must not interpret silence as permission.

## Decision
Any failure to obtain a definite decision returns **HTTP 503** (`Policy engine unavailable; request denied (fail closed)`), never an allow, and
no decision is returned if it could not be audited. Policy changes that OPA cannot confirm are rolled back, and an approval during an OPA outage leaves the request `PENDING`.
Token validation also fails closed: if the JWKS cannot be fetched and nothing is cached, requests are rejected.

## Consequences
* (+) No outage or partial failure can widen access. Verified by tests (OPA 500 → 503, request stays pending, no partial DB state).
* (−) Availability of every dependent application is now bounded by OPA, PostgreSQL and Keycloak. Mitigations (retry/circuit breaker, decision cache with invalidation, HA) are on the roadmap and must preserve this property.
