# ADR-004: Keycloak (OIDC), RS256, API as a pure resource server

* Status: accepted (supersedes the original homemade HMAC JWT + BCrypt demo login)
* Date: 2026-12

## Context
The first iteration signed its own HS256 tokens with a shared secret and stored demo users in the app. That makes the API an identity provider and puts a signing secret next to the data.

## Decision
Identity is Keycloak's job. The API validates bearer tokens only: **RS256** (nothing else: blocks `alg=none` and HS256 key confusion), signature against the realm JWKS,
exact `iss`, `aud` containing `pac-api`, `exp`/`nbf`. The API holds **no signing secret**. Roles come from `realm_access.roles`. Access tokens live 5 minutes;
refresh tokens rotate and reuse revokes the family. JWKS is cached and refreshed on an unknown `kid` at most once per 30 s, so keys rotate without a restart ([KEY_ROTATION.md](../KEY_ROTATION.md)).
The decoder is hand-built on Nimbus rather than `issuer-uri` discovery so the browser-facing issuer URL and the in-network JWKS URL can differ.

## Consequences
* (+) Standard flows, MFA/SSO possible, rotation tested live.
* (−) Stateless tokens cannot be revoked before expiry (≤ 5 min), threat model R7.
* (−) Dev realm ships demo users and password grants (R1). Authorization Code + PKCE is on the roadmap.
