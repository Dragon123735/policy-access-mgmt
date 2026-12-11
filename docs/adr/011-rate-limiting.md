# ADR-011: Per-user token-bucket rate limiting, in-process

* Status: accepted
* Date: 2026-12

## Context
Authorization endpoints are cheap to call and expensive to run (OPA, audit write under a global lock). A single client should not starve the rest.

## Decision
Bucket4j token bucket per authenticated principal (client IP when unauthenticated), 60 requests/minute by default, in a bounded Caffeine cache, applied *after* authentication so buckets are keyed on a verified identity. 429 when exhausted.

## Consequences
* (+) Simple, no extra infrastructure; tested.
* (−) Per instance: N replicas allow N× the limit (R9). The IP fallback uses the socket address and is wrong behind a proxy without trusted-header handling.
* (−) The limit is global across endpoints; different budgets for decisions vs management are not implemented.
