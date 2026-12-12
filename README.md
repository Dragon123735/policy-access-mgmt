# Policy-as-Code Access Management

A self-hostable authorization service. Applications ask **"may this subject do this action on this resource?"**
over REST; the answer comes from [Open Policy Agent](https://www.openpolicyagent.org/) policies (RBAC + ABAC in Rego)
or from a Zanzibar-style relationship graph (ReBAC). Policies live in PostgreSQL, are versioned, can only be changed
by **two different administrators**, can be **dry-run against real audit history before they go live**, and every
decision lands in a **tamper-evident, hash-chained audit log** that detects edits, deletions and forgeries.

```mermaid
flowchart LR
    subgraph clients[Clients]
        UI[Web UI]
        CLI[pac CLI]
        SVC[Other services]
    end
    KC[(Keycloak<br/>OIDC / RS256)]
    subgraph app[Spring Boot API]
        SEC[JWT validation<br/>+ rate limit]
        AZ[Authorize]
        RB[ReBAC engine]
        CR[Change requests<br/>two-person rule]
        AUD[Audit chain<br/>HMAC-SHA256]
    end
    PG[(PostgreSQL 15<br/>policies, versions, tuples,<br/>audit chain)]
    OPA[OPA<br/>live decisions]
    SBX[OPA sandbox<br/>simulate / validate only]

    clients -- "Bearer JWT" --> SEC
    clients -. "login" .-> KC
    SEC -. "JWKS" .-> KC
    SEC --> AZ & RB & CR
    AZ -- "mTLS" --> OPA
    CR -- "mTLS, on approval" --> OPA
    CR -- "mTLS, candidate only" --> SBX
    AZ & RB --> AUD
    AUD --> PG
    CR --> PG
    RB --> PG
```

## Quick start

Needs Docker with Compose v2. Nothing else (the build runs in containers).

```bash
cp .env.example .env      # development values; see the file for how to generate your own
docker compose up --build # first build takes a few minutes
```

| What | URL |
|---|---|
| Web UI | http://localhost:8081 |
| API + Swagger UI | http://localhost:8080/swagger-ui.html |
| Keycloak admin | http://localhost:8180 (user `admin`, password = `KEYCLOAK_ADMIN_PASSWORD` from `.env`) |

Demo accounts (defined in `keycloak/realm-pac.json`, **development only**):

| User | Password | Can |
|---|---|---|
| `admin` | `admin` | everything; files change requests |
| `admin2` | `admin2` | everything; the "second person" who approves `admin`'s changes |
| `user` | `user` | ask authorization questions about **themselves** only |

Then, with the stack up, run the live end-to-end check (49 assertions against the real services):

```bash
scripts/smoke-test.sh
```

## What it does

| Capability | Where to look |
|---|---|
| **RBAC + ABAC** decisions in Rego, default-deny, human-readable `reasons` | `policies/*.rego`, `POST /api/v1/authorize` |
| **ReBAC**: `object#relation@subject` tuples; `this`, `computed_userset`, `tuple_to_userset` rewrites; **check** (with proof path), **expand**, **list-objects** | `rebac/`, `/api/v1/rebac/*`, [ADR-008](docs/adr/008-rebac-in-postgresql.md) |
| **Policy versioning**: every change is an immutable version; line **diff** between any two; **rollback** appends a new version with old content | `policy/`, `/api/v1/policies/{id}/versions`, `/diff`, `/rollback` |
| **Two-person rule**: a change takes effect only after a *different* admin approves it; stale requests are refused (409) | `ChangeRequestService`, `/api/v1/change-requests`, [ADR-009](docs/adr/009-two-person-rule.md) |
| **Simulation**: replay the last *N* audited decisions against a candidate policy in a separate sandbox OPA and see which would flip | `PolicySandbox`, `POST /api/v1/policies/simulate`, [ADR-010](docs/adr/010-sandbox-opa-for-simulation.md) |
| **Tamper-evident audit log**: keyed hash chain, append-only trigger, `/audit/verify`, checkpoints for truncation | `audit/`, [ADR-007](docs/adr/007-hash-chained-audit-log.md) |
| **OIDC authentication** (Keycloak), RS256 + JWKS with key rotation, no signing secret in the API | [docs/KEY_ROTATION.md](docs/KEY_ROTATION.md), [ADR-004](docs/adr/004-oidc-resource-server.md) |
| **mTLS** between the API and both OPA instances | `certs/gen-certs.sh`, [ADR-005](docs/adr/005-mtls-to-opa.md) |
| **Fail-closed**: OPA down or ambiguous ⇒ `503`, never an implicit allow | [ADR-003](docs/adr/003-fail-closed.md) |
| **Rego unit tests** with a coverage floor, run in CI | `policies/*_test.rego`, `scripts/rego-test.sh` |
| CLI (`pac`), web UI, Swagger, per-user rate limiting, CORS allow-list | `cli/`, `ui/`, [ADR-011](docs/adr/011-rate-limiting.md) |

Design rationale lives in [`docs/adr/`](docs/adr/README.md); the security analysis (STRIDE per component, mitigations,
**residual risks**) is in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md); vulnerability reporting is in [`SECURITY.md`](SECURITY.md).

## A tour (curl)

```bash
KC=http://localhost:8180/realms/pac/protocol/openid-connect/token
tok() { curl -s $KC -d grant_type=password -d client_id=pac-cli -d username=$1 -d password=$1 | python3 -c 'import json,sys;print(json.load(sys.stdin)["access_token"])'; }
ADMIN=$(tok admin); ADMIN2=$(tok admin2); USER=$(tok user)
api() { curl -s -H "Authorization: Bearer $1" -H 'Content-Type: application/json' "${@:2}"; }

# 1. A decision (RBAC: USER may read). Non-admins can only ask about themselves; roles come from the token.
api $USER -X POST localhost:8080/api/v1/authorize \
  -d '{"subject":{"id":"user"},"resource":{"type":"doc"},"action":"read"}'

# 2. Propose a policy: 202 + a PENDING change request. It is NOT live yet.
api $ADMIN -X POST localhost:8080/api/v1/policies \
  -d '{"name":"demo","description":"","rego_code":"package authz\nimport rego.v1\nallow if input.action == \"ping\""}'
#    ...the same admin cannot approve it (403); a different one can:
api $ADMIN2 -X POST localhost:8080/api/v1/change-requests/<id>/approve -d '{"comment":"lgtm"}'

# 3. Dry-run a candidate against the last 100 audited decisions before proposing it
api $ADMIN -X POST localhost:8080/api/v1/policies/simulate \
  -d '{"rego_code":"package authz\nimport rego.v1\nallow if input.action == \"write\"","limit":100}'
#    -> {"evaluated":..., "unchanged":..., "newly_allowed":..., "newly_denied":..., "flips":[...up to 50...]}

# 4. Relationships: docs inherit "viewer" from their parent folder
api $ADMIN -X PUT  localhost:8080/api/v1/rebac/namespaces/doc -d @doc-schema.json
api $ADMIN -X POST localhost:8080/api/v1/rebac/tuples -d '{"object":"doc:a","relation":"parent","subject":"folder:f"}'
api $ADMIN -X POST localhost:8080/api/v1/rebac/tuples -d '{"object":"folder:f","relation":"viewer","subject":"user:user"}'
api $USER  -X POST localhost:8080/api/v1/rebac/check  -d '{"object":"doc:a","relation":"viewer","subject":"user:user"}'
#    -> {"allowed":true,"proof":["doc:a#viewer <- parent folder:f -> viewer",
#                                 "folder:f#viewer <- direct tuple user:user"],"decision_id":"..."}

# 5. Is the audit log intact? Record a checkpoint, verify against it later.
api $ADMIN localhost:8080/api/v1/audit/head
api $ADMIN "localhost:8080/api/v1/audit/verify?expected_seq=42&expected_hash=<hash from head>"
```

## CLI

```bash
gradle :cli:build                                     # -> cli/build/libs/pac-cli.jar
alias pac='java -jar cli/build/libs/pac-cli.jar'
export PAC_TOKEN=$(pac login -u admin -p admin --raw)

pac policy list
pac policy create --file policies/rbac.rego           # files a change request
pac change list --status PENDING
PAC_TOKEN=$(pac login -u admin2 -p admin2 --raw) pac change approve <id> --comment ok
pac policy simulate --file candidate.rego --policy <id> --limit 200
pac policy versions <id>;  pac policy diff <id> --from 1 --to 3;  pac policy rollback <id> --to 1
pac rebac check --object doc:a --relation viewer --subject user:user      # exit 0 allowed, 3 denied
pac audit head > checkpoint.json
pac audit verify --expect-seq 42 --expect-hash <hash>                      # exit 0 intact, 4 TAMPERING
```

Exit codes: `authz check` / `rebac check` → 0 allowed, 3 denied; `audit verify` → 0 intact, 4 tampered; 1 = API/transport error; 2 = bad arguments.

## Screenshots

Real captures from Chromium driving the running stack (`scripts/screenshots.sh`, Playwright in a container, 1280 px wide).
The data was seeded through the API first (two admins, so the two-person rule is genuinely exercised); nothing is mocked.

| | |
|---|---|
| **Sign-in** | ![Sign-in](docs/screenshots/01-login.png) |
| **Policy list** | ![Policy list](docs/screenshots/02-policy-list.png) |
| **Version history with a line diff (v1 → v2)** | ![Version diff](docs/screenshots/03-policy-version-diff.png) |
| **Policy editor + simulation**: the candidate would flip two audited `write` decisions from DENY to ALLOW | ![Editor and simulation](docs/screenshots/04-policy-editor-simulation.png) |
| **Authorization test: allow** | ![Allow](docs/screenshots/05-authz-allow.png) |
| **Authorization test: deny (default deny)** | ![Deny](docs/screenshots/06-authz-deny.png) |
| **Approvals (two-person rule)**: `admin2`'s pending request with its diff; `admin` may approve it, `admin2` could not | ![Approvals](docs/screenshots/07-approvals.png) |
| **Relationship check with proof path** (doc inherits `viewer` from its parent folder) | ![ReBAC](docs/screenshots/08-rebac.png) |
| **Audit log with hash-chain verification** ("chain intact") | ![Audit chain](docs/screenshots/09-audit-chain.png) |
| **`user` asks about someone else → 403** (server-side self-only rule) | ![403 other subject](docs/screenshots/10-user-403-other-subject.png) |
| **`user` hits an admin endpoint → 403.** The UI hides admin tabs from non-admins, so the tab was revealed through the page's DOM to show that the *server* refuses | ![403 admin action](docs/screenshots/11-user-403-admin-action.png) |

To reproduce: `docker compose up --build -d && scripts/screenshots.sh`. The browser talks only to the UI origin: nginx proxies
`/api` and, for login, Keycloak's token endpoint (`/auth/token`), so there are no cross-origin calls.

## Tests

```bash
gradle build              # unit + integration (Testcontainers PostgreSQL, WireMock) + CLI tests
scripts/rego-test.sh      # opa test --coverage in a container, fails below 95 % per file
scripts/smoke-test.sh     # against a running `docker compose up` stack
```

Integration tests need Docker; without it they are **skipped, not failed**. Highlights: forged/expired/wrong-audience tokens,
`alg=none` and HS256 key-confusion, JWKS key rotation; two-person rule races and stale approvals; ReBAC cycles and
resource budgets; audit-chain edits, mid-chain deletes, key-less forgeries, tail truncation and 6-thread concurrent writers.

Last full run on the development machine (JDK 21, Docker 29): **144 JVM tests (app 120, CLI 24), 0 failed, 0 skipped**;
**21 Rego tests, 100 % coverage**; **49/49 live smoke checks** after `docker compose down -v && docker compose up --build`.

## Not verified (read this)

* **The UI was driven in a real browser (Chromium via Playwright) once, for the screenshots below**: login, every screen shown, and the two 403 cases.
  That is a scripted walkthrough of the happy paths (`e2e/screenshots.js`), **not** a regression suite: there are no assertions on
  edge cases, other browsers, mobile layouts or accessibility, and it is not part of CI. The XSS posture (no `innerHTML`) is by construction, not browser-tested.
* **CI** (`.github/workflows/ci.yml`: JVM tests on JDK 17 + Gradle 8.10.2, Rego tests with coverage floor, Docker image builds)
  passed on GitHub for the first push of this version. Local runs used JDK 21 + Gradle 9 compiling with `--release 17`.
* **No performance numbers.** No load test has been run, so none are claimed.
* **Keycloak runs in `start-dev`** (HTTP, embedded H2). Production TLS/HA/DB are not exercised.
* OPA runs as `openpolicyagent/opa:latest` (unpinned); the Rego tests passed against whatever `latest` was at the time.
* The two-person rule, audit chain and simulation were verified against **one** application instance. Multi-instance
  correctness rests on PostgreSQL advisory locks and row locks (tested for concurrent writers in one JVM, not across JVMs).

## Roadmap (deliberately not built yet)

| Area | Planned |
|---|---|
| **Resilience & performance** | Retry/circuit-breaker around OPA that still fails closed; decision cache with correct invalidation on policy change; readiness/liveness probes; k6 load tests with honest numbers |
| **Detection & SDK** | Anomaly detector over the audit stream (e.g. denial bursts, unusual-hours admin actions); client SDKs (Java/Python/TypeScript) |
| **Observability** | OpenTelemetry traces through nginx → API → OPA, Prometheus metrics, Grafana dashboards, structured logs with tokens redacted |
| **Frontend** | React + TypeScript UI with Authorization Code + PKCE (removing the dev password grant), Playwright end-to-end tests, real screenshots |
| **Supply chain & hardening** | Coverage gate (JaCoCo ≥ 80 %), CodeQL/Semgrep, Trivy image scan, dependency-check, SBOM, committed Gradle wrapper, distroless read-only images, CSP/HSTS, `docs/ASVS.md` |
| **Cloud** | Terraform for AWS (validated with `terraform validate` + `tflint`; not applied) |
| **Audit** | Ship the chain head to an external write-once store automatically (today: manual checkpoints via `audit head`) |

## Production hardening checklist (not done here, on purpose)

* **Secrets**: `AUDIT_HMAC_KEY`, DB and Keycloak credentials come from a secret manager, not `.env`. The audit key must **not** be
  readable by whoever administers the database (see the threat model).
* **Keycloak**: `start` mode with external PostgreSQL, TLS, HA; disable the dev password grants on `pac-ui`/`pac-cli`; remove demo users and the example service-client secret.
* **OPA**: certificate authentication is on, but any holder of a client cert has full access. Add `--authorization=basic` with a per-client policy and per-service certificates from a real CA (short-lived).
* **TLS** in front of nginx and the API; HSTS and a strict CSP; self-host Bootstrap with SRI.
* **Rate limiting** is per instance; use a shared backend (Bucket4j + Redis) behind multiple replicas.
* Pin image tags and digests (including OPA), run read-only, add container healthchecks.
* Replace "DB then OPA in one transaction" with an outbox + reconciler if you cannot tolerate the small window described in [ADR-002](docs/adr/002-postgresql-as-source-of-truth.md).
* Back up PostgreSQL **and** store audit checkpoints somewhere the DB administrator cannot write.

## Layout

```
├── app/             Spring Boot service (package com.example.pac)
│   ├── audit/       hash chain + verifier          ├── rebac/    evaluator, schema, tuple store
│   ├── policy/      versions, change requests, diff, sandbox/simulation
│   ├── opa/         PolicyEngine port + REST adapter (live and sandbox instances)
│   ├── security/    JWT validation, caller identity, rate limit    ├── service/  authorize, audit, policy catalogue
│   └── resources/db/migration/   V1 init · V2 ReBAC + lifecycle · V3 audit chain
├── cli/             picocli client            ├── ui/        plain HTML/JS + nginx (interim UI)
├── policies/        Rego + Rego unit tests    ├── keycloak/  realm export (dev)
├── certs/           dev CA / mTLS generator   ├── scripts/   rego-test.sh · smoke-test.sh
└── docs/            THREAT_MODEL.md · KEY_ROTATION.md · adr/
```

No license file is included; add one before reusing this code.
