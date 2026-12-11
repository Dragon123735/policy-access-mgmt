# Execution plan

Working rules: every phase ends with **build → all tests → stack up → live verification → git commit**.
The stack must never be left broken between phases. Anything I cannot verify is recorded in the
[verification ledger](#verification-ledger) instead of being claimed.

Toolchain: JDK 21 + Gradle 9 (Homebrew), Docker Desktop. Terraform, tflint, `opa`, k6, Go and Python 3.12 are
**run from pinned Docker images** (nothing extra installed on the host; identical in CI).

| # | Phase | Main files | Key risks |
|---|-------|-----------|-----------|
| 1 | Identity & authn | `keycloak/realm-pac.json`, `docker-compose.yml`, `certs/gen-certs.sh`, `app/.../config/SecurityConfig`, `security/*`, `opa/OpaPolicyEngine`, CLI/UI login | Issuer mismatch between browser and container URLs (fix: fixed Keycloak hostname); OPA mTLS flags; replacing the homemade JWT without breaking tests |
| 2 | Authz engine | `V2__*.sql`, `rebac/*`, `policy/version*`, `approval/*`, `policies/*_test.rego` | ReBAC semantics (userset rewrite, cycles); simulate must not mutate live OPA state; two-person rule races |
| 3 | Resilience & perf | Resilience4j config, `DecisionCache`, probes, `loadtest/k6.js` | Cache invalidation correctness; fail-closed must survive retries/breaker; honest numbers |
| 4 | Audit & detection | `V3__*.sql` hash chain, `AuditChain*`, `detector/` (FastAPI), `sdk/` | Concurrent writers vs chain ordering (advisory lock); Python 3.12 only in Docker |
| 5 | Observability | OTel agent/config, Jaeger, Prometheus, Grafana provisioning | Trace propagation through nginx → app → OPA; no tokens in logs |
| 6 | Frontend | `web/` (React+TS+Vite), Playwright | Largest surface; OIDC PKCE; e2e flakiness |
| 7 | Supply chain & hardening | Dockerfiles, CSP, `docs/ASVS.md`, CI workflow, wrapper | Distroless + read-only FS; coverage gate ≥ 80 % must be earned, not configured away |
| 8 | Cloud | `infra/terraform/` | Cannot apply; only `validate` + `tflint` |
| 9 | Docs | README, `docs/THREAT_MODEL.md`, `docs/adr/*`, `SECURITY.md` | Screenshots require a real browser run |

## Verification ledger
Filled in as phases complete (see bottom of README for the final table).

### Phase 1 - done (identity & authentication)
| Item | How verified |
|---|---|
| OIDC via Keycloak 26.0.7, realm export committed | Live: tokens obtained for admin/user/service; claims inspected (RS256, iss, aud=pac-api, roles, 300 s TTL) |
| RS256 + JWKS validation, alg pinning, iss/aud/exp checks | 10 integration + 7 unit tests (forged key, same-kid forgery, HS256 confusion, `alg=none`, expired, wrong iss/aud) |
| Key rotation | Unit tests (introduce / retire / rate-limited refresh / outage) **and** live: added a key in Keycloak, running app accepted it, no restart |
| Refresh-token rotation | Live: reuse of an old refresh token -> HTTP 400 and token family revoked |
| mTLS app -> OPA (dev CA via `certs/gen-certs.sh`) | Live: no client cert -> handshake fails; plain HTTP -> 400; with cert -> 200; OPA port not published; app synced policies over mTLS |
| USER may only query self; subject rebuilt from token | Unit + integration + live (body-claimed `ADMIN` stays denied; other subject -> 403; admin/service may query anyone) |
| Not verified | Browser rendering of the UI login (CORS preflight and token endpoint verified with curl only); Keycloak behind TLS/prod mode |
