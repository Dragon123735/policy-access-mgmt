# Signing-key rotation runbook

Access tokens are RS256 JWTs signed by Keycloak. The API holds **no secret**: it fetches public keys from the
realm's JWKS endpoint and trusts a token only if its signature verifies against a published key, `alg` is
exactly `RS256`, `iss` equals the configured issuer, `aud` contains `pac-api`, and `exp`/`nbf` are valid.

## How the API handles keys (`security/TokenValidation.java`)

| Behaviour | Setting | Why |
|---|---|---|
| Keys cached for `app.auth.jwks-cache-ttl` (5 m) | `jwks-cache-ttl` | no IdP round-trip per request |
| Unknown `kid` ⇒ one re-fetch, at most once per `jwks-min-interval` (30 s) | `jwks-min-interval` | new keys are picked up **without a restart**; garbage `kid`s cannot hammer the IdP |
| Retired key stops verifying when the cached set expires | `jwks-cache-ttl` | revocation latency is bounded by the TTL |
| IdP unreachable and nothing cached ⇒ validation fails | – | fail closed |
| Only `RS256` | – | blocks `alg=none` and HS256 key-confusion forgeries |

## Rotating the key (zero downtime)

1. **Introduce** the new key with a higher priority than the current one. Keycloak now signs new tokens with it
   but keeps publishing the old one:
   ```bash
   curl -X POST $KC/admin/realms/pac/components -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
     -d '{"name":"rsa-2027","providerId":"rsa-generated","providerType":"org.keycloak.keys.KeyProvider",
          "config":{"priority":["200"],"keySize":["2048"],"enabled":["true"],"active":["true"]}}'
   ```
   (Admin console: *Realm settings → Keys → Add provider → rsa-generated*.)
2. **Overlap.** Tokens signed by the old key remain valid until they expire (access-token lifespan: 5 minutes).
   Wait at least `accessTokenLifespan + jwks-cache-ttl` (≈ 10 minutes).
3. **Retire** the old key: set it *passive* (stops signing, still verifies) and later *disabled* (stops being published)
   or delete the provider. Once the API's cached JWKS expires, tokens signed by it are rejected.
4. **Emergency rotation** (key compromise): disable/delete the old key immediately; every token signed with it
   dies as soon as each API instance's cache expires (≤ `jwks-cache-ttl`). Lower the TTL if you need faster revocation
   and accept the extra IdP traffic.

## Verification

* Automated: `TokenValidationTest` covers *new key picked up*, *retired key rejected after cache expiry*,
  *unknown-`kid` fetches are rate limited*, *HS256 / unsigned tokens rejected*, *IdP outage fails closed*.
* Live (performed against the Compose stack): obtained a token (kid `Cs5m…`), added a priority-200 key in Keycloak,
  obtained a token with a new kid (`9wEV…`); the **running** API accepted both, and the JWKS endpoint listed both keys.

## Refresh tokens

The realm sets `revokeRefreshToken=true` and `refreshTokenMaxReuse=0`: every refresh issues a **new** refresh token
and the old one is dead. Presenting an already-used refresh token is treated as theft: Keycloak rejects it
(HTTP 400 `invalid_grant`) and revokes the whole token family, so the legitimate holder must log in again.
Verified live in the Compose stack.
