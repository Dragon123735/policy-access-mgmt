# Threat model

Scope: the system in this repository as deployed by `docker-compose.yml`. Method: STRIDE per component, with
mitigations tied to code or tests, then an explicit list of **residual risks** (things that are *not* solved).
Status of each mitigation is marked: **T** = covered by an automated test, **L** = verified live (`scripts/smoke-test.sh`
or manual), **D** = design/configuration only (not exercised).

## 1. What we protect

| Asset | Why it matters |
|---|---|
| **Decision correctness** (policies, ReBAC tuples) | A wrong "allow" is a privilege escalation in every application that trusts this service |
| **Policy history & change approvals** | Evidence of who changed access rules and who approved it |
| **Audit log integrity** | Forensics and compliance; an attacker's first move is to erase their trail |
| **Credentials** (DB password, `AUDIT_HMAC_KEY`, Keycloak admin, OPA client key) | Each unlocks a different part of the system |
| **Availability of decisions** | Callers depend on answers; but see fail-closed below: unavailability must never become "allow" |

## 2. Architecture and trust boundaries

```mermaid
flowchart LR
    U[User / admin<br/>browser or CLI]:::untrusted
    SVC[Calling service]:::untrusted
    subgraph B1[Boundary 1: network edge]
        NGX[nginx + UI]
        API[Spring Boot API]
    end
    KC[Keycloak]:::trusted
    subgraph B2[Boundary 2: private compose network]
        OPA[OPA live]
        SBX[OPA sandbox]
        PG[(PostgreSQL)]
    end
    U -->|HTTPS in prod, HTTP in dev| NGX --> API
    SVC -->|Bearer JWT| API
    U -.->|login| KC
    API -.->|JWKS| KC
    API -->|mTLS| OPA
    API -->|mTLS| SBX
    API -->|JDBC| PG
    classDef untrusted fill:#fdd,stroke:#a33;
    classDef trusted fill:#dfd,stroke:#3a3;
```

* **Untrusted:** every request body, header and token until verified; the browser; calling services.
* **Trusted for identity:** Keycloak (issuer of tokens). Compromise of its signing key defeats authentication; nothing here can compensate.
* **Private network:** OPA, sandbox OPA and PostgreSQL have **no published ports**; only the API can reach them.
* **Administrators are not fully trusted individually**: the two-person rule and the audit chain exist because one admin (or one stolen admin token) should not be able to silently change access rules or erase evidence.

Attacker profiles considered: (A) anonymous internet user; (B) authenticated low-privilege user; (C) one compromised/malicious admin; (D) attacker with SQL access to PostgreSQL (SQL injection elsewhere, stolen DB credentials, malicious DBA); (E) attacker on the internal network; (F) compromised calling service (holds `AUTHZ_SERVICE` credentials).

## 3. STRIDE by component

### 3.1 API: authentication and request handling

| | Threat | Mitigation | Status |
|---|---|---|---|
| S | Forged token (own key, `alg=none`, HS256 with the public key as secret, same-`kid` forgery) | Only RS256; signature checked against Keycloak JWKS; `iss`, `aud=pac-api`, `exp`/`nbf` enforced (`TokenValidation`) | T (`TokenValidationTest`, `SecurityIntegrationTest`) |
| S | Token replay after theft | 5-minute access tokens; refresh-token rotation with reuse detection (`revokeRefreshToken`, max reuse 0) | L (reuse → 400, family revoked) |
| S | Impersonating another subject in `/authorize` | Non-privileged callers may only query themselves; the subject document is **rebuilt from the verified token** (ADR-006) | T, L |
| T | Tampered request body (e.g. self-asserted `roles:["ADMIN"]`) | Same as above: roles for non-privileged callers come from the token, never the body | T, L |
| R | "I never made that decision/change" | Every decision is audited with a decision id; policy versions record author; change requests record requester and approver | T |
| I | Stack traces / internals in errors | `server.error.include-message/stacktrace: never`; `GlobalExceptionHandler` returns an `ApiError` envelope; unhandled → generic 500 | T |
| I | Audit/policy data to the wrong role | `/policies`, `/change-requests`, `/audit`, `/rebac` management are `ADMIN` only; `check` and `list-objects` are self-only for non-privileged callers | T (`SecurityIntegrationTest`, `RebacIntegrationTest`) |
| D | Request flooding | Bucket4j token bucket per authenticated user (IP fallback), 60/min default, bounded cache (ADR-011) | T |
| D | JWKS endpoint hammering via random `kid`s | Refresh at most once per `jwks-min-interval` | T |
| D | Expensive ReBAC queries | Node budget (5 000), depth limit (64), candidate cap for list-objects, body size/pattern validation | T |
| D | Huge Rego / diff inputs | `rego_code` max 200 000 chars; diff limited to 3 000 lines | T |
| E | Privilege escalation via role mapping | Roles read only from `realm_access.roles` of a *verified* token; admin endpoints require `ROLE_ADMIN` | T |
| E | CSRF | Stateless bearer API, no cookies, CSRF disabled deliberately | D |
| E | Cross-origin abuse | CORS allow-list from config; evil origin gets no `Access-Control-Allow-Origin` | L |

### 3.2 Policy lifecycle (change requests, versions)

| | Threat | Mitigation | Status |
|---|---|---|---|
| T | One admin silently changes access rules | Two-person rule: requester ≠ approver, checked on the verified identity; also applies to delete and rollback (ADR-009) | T, L |
| T | Approving a change that is stale (policy changed since review) → overwriting a newer change | Request carries `base_version`; mismatch → 409 | T |
| T | Same request applied twice / race between two approvers | Row lock (`SELECT … FOR UPDATE`) + status check; second decision → 409 | T (sequential), D (true race) |
| T | Approver sees one thing, applies another | The request stores the Rego itself (immutable columns); approval applies exactly that text; diff endpoint shows it | T |
| T | Invalid or malicious Rego reaching live OPA | Compiled against the **full active set in the sandbox OPA** at request time, and again by live OPA at approval; a failure at approval rolls the DB back | T, L |
| R | Denying who proposed/approved | `created_by` (author), `requested_by`, `decided_by`, `decided_at`, comment; `policy_versions` is append-only and survives policy deletion | T |
| D | Approval blocked because OPA is down | Returns 503 and leaves the request PENDING (no partial state) | T |
| E | Rego that exfiltrates or calls out (`http.send`) | **Not mitigated by the application.** OPA is configured without capability restrictions; a malicious but approved policy could use built-ins. See residual risk R5 | – |

### 3.3 ReBAC

| | Threat | Mitigation | Status |
|---|---|---|---|
| S/E | A user grants themselves access | Tuple and schema management are `ADMIN`-only | T |
| E | Granting through a computed-only relation (`admin := owner`) | Tuples are validated against the schema; computed-only relations cannot be assigned directly | T |
| T | Malformed ids to smuggle separators (`type:id#rel`) | Strict regexes for types, ids and relations; subjects parsed explicitly | T |
| D | Cycles / deep nesting to loop or blow the stack | Visited set per query; node budget; depth limit → 400 | T |
| I | Probing other people's access | `check`/`list-objects` restricted to the caller's own `user:<name>` unless ADMIN/AUTHZ_SERVICE; a userset subject is not "self" | T |
| R | Unlogged relationship checks | Every check is written to the audit chain (kind `REBAC`) | T |

### 3.4 Audit log (hash chain)

| | Threat | Mitigation | Status |
|---|---|---|---|
| T | Edit a past entry | Entry hash = HMAC-SHA256(key, prev_hash ‖ canonical entry); verification recomputes; mismatch reported with the failing `seq` | T, L |
| T | Delete from the middle | Gap in `seq` / broken `prev_hash` | T |
| T | Forge a new entry with a plausible hash | Hash needs the HMAC key, which is **not in the database** (ADR-007) | T |
| T | Truncate the tail | A plain chain cannot show this; with a recorded checkpoint (`/audit/head` → `/audit/verify?expected_seq&expected_hash`) truncation and history rewrite are detected | T, L |
| T | Casual `UPDATE`/`DELETE` through the app user or SQL injection | `BEFORE UPDATE OR DELETE` trigger raises; `TRUNCATE` is covered by the chain/checkpoint, not the trigger | T, L |
| T | Concurrent writers fork the chain | Advisory lock (key 7002) taken through the *same* transaction (`AdvisoryLock`, `Propagation.MANDATORY`) | T (6 threads) |
| R | Denial of a logged decision | Decision id returned to the caller and stored | T |
| I | Sensitive data in the log | Stores subject, resource, action, outcome, reason only; request `context` and token are **not** persisted | D |
| D | Verification cost / audit write latency | Appends are serialised (one lock); verify is O(n), streamed in batches of 500 | T (correctness only; no benchmark) |

### 3.5 OPA (live and sandbox)

| | Threat | Mitigation | Status |
|---|---|---|---|
| S | Anyone on the network queries or rewrites policies | mTLS: `--authentication=tls`, client certs from the dev CA only; no published ports | L (no cert → handshake fail; plain HTTP → 400) |
| T | Policy changes bypassing the approval workflow | Only the API holds a client certificate; **but** any holder has full OPA access (R3) | L / D |
| I | Policy leakage | Not reachable from outside the compose network | L |
| D | OPA down / slow | Fail closed: 503, never allow (ADR-003) | T |
| E | Simulation affecting live decisions | A separate OPA instance with its own URL; the sandbox client never falls back to the live URL; sandbox restored after each run | T, L |
| T | Two simulations interleaving on the shared sandbox | Advisory lock 7001 around every sandbox use; sandbox re-synced to the active set before each run | T (unit), D (cross-instance) |

### 3.6 PostgreSQL

| | Threat | Mitigation | Status |
|---|---|---|---|
| T/E | SQL injection | JPA / bound parameters throughout; the only native SQL uses bound parameters or constants | D (code review; no scanner run) |
| T | Direct DB tampering with policies | Not preventable by the app: the DB is the source of truth. Detective control: version history + audit chain; policies re-pushed to OPA at startup | – (R2) |
| I | Credential exposure | Password only from environment (`.env`, git-ignored); no published DB port | D |
| D | Lost state | Named volume; no backup tooling included | – |

### 3.7 Keycloak

| | Threat | Mitigation | Status |
|---|---|---|---|
| S | Weak/default credentials | **Dev realm ships demo users with trivial passwords and a documented service secret.** Documented as dev-only; must be replaced | – (R1) |
| S/E | Direct (password) grants allow credential stuffing from any client | Enabled only for the dev clients `pac-ui`/`pac-cli`; to be replaced by Authorization Code + PKCE (roadmap) | – (R1) |
| T | Signing-key compromise or rotation mishap | Runbook and zero-downtime rotation tested ([KEY_ROTATION.md](KEY_ROTATION.md)) | T, L |
| D | IdP outage | Cached keys keep validating until TTL; with nothing cached, validation fails closed | T |

### 3.8 Clients (UI, CLI)

| | Threat | Mitigation | Status |
|---|---|---|---|
| I/E | XSS stealing the token | UI builds DOM with `textContent` only (no `innerHTML`); token in `sessionStorage` (readable by same-origin script, hence the strict rule) | D (not browser-tested) |
| I | CLI leaking refresh tokens | `login` never prints the refresh token; `--raw` prints only the access token | T |
| I | Secrets in shell history | CLI prompts for password if `-p` has no value; tokens via env | D |

## 4. Residual risks (not solved, in rough order of importance)

| # | Risk | Why it remains | What would reduce it |
|---|---|---|---|
| **R1** | **Dev credentials and flows are in the repo**: demo users (`admin/admin`…), service-client secret `dev-only-pac-service-secret-change-me`, password grants, Keycloak in `start-dev` over HTTP | Needed for a one-command demo | Remove the demo realm; Authorization Code + PKCE; production Keycloak; secret manager |
| **R2** | **Attacker D + the HMAC key** can rewrite history *and* recompute a valid chain. The key sits in the API's environment; whoever can read the API process environment (or the compose file / `.env`) holds it | An HMAC needs a verifier-side secret; keeping it in the same host is the cost of a self-contained demo | Key in a KMS/HSM that signs but cannot export; anchor chain heads externally on a schedule (roadmap); separate duties between DBA and platform admin |
| **R3** | **OPA client certificate = full OPA control.** A stolen API key/cert bypasses the whole approval workflow by talking to OPA directly | OPA authenticates but does not authorize per client here | `--authorization=basic` + per-client policy; short-lived certs; network policy |
| **R4** | **Checkpoints are manual.** Tail truncation is only detectable if someone stored `/audit/head` somewhere the DB admin cannot write | Needs infrastructure outside this repo | Scheduled export to WORM storage (S3 Object Lock, transparency log) |
| **R5** | **An approved Rego policy is trusted code** inside OPA (built-ins like `http.send` are not restricted); two admins colluding, or one careless approval, can ship a harmful policy | Rego's power is the product | Restrict capabilities (`--capabilities`), require the simulation result in the approval, mandatory review of the diff |
| **R6** | **Two admins can collude** (or one person holds both accounts). The rule prevents *one* actor, not two | Fundamental to a two-person rule | Separate IdP groups per approver role; approval from a different team; alerting on same-device/IP approvals |
| **R7** | **Tokens cannot be revoked before expiry** (≤ 5 min) | Stateless validation by design (ADR-004) | Shorter TTL, introspection for admin actions, token binding |
| **R8** | **Simulation is approximate.** It replays `subject`/`resource`/`action` from the audit log; the request `context` is not stored so it replays as empty; only Rego (kind `POLICY`) decisions, not ReBAC; the sandbox uses the *current* active set as the baseline | Audit schema stores no context (privacy) | Persist a context digest or allow-listed context fields |
| **R9** | **Rate limiting is per instance** and keyed on identity (IP fallback behind a proxy needs trusted `X-Forwarded-For` handling) | In-process Caffeine buckets | Shared bucket store; edge rate limiting |
| **R10** | **Availability of the audit chain**: appends are serialised through one lock, and a failed audit write fails the decision (fail closed) | Needed for a gap-free chain | Batch/sequence reservation; accept the throughput limit knowingly (not measured here) |
| **R11** | **DB-then-OPA is not atomic.** If the DB commit fails after OPA accepted a push, OPA is ahead of the DB until the next startup sync | Two systems, no 2PC | Outbox + reconciler loop; periodic drift check |
| **R12** | **Unverified in practice:** the browser UI beyond a scripted happy-path walkthrough (XSS posture is by construction, not tested adversarially), TLS termination in front of nginx (absent), multi-instance behaviour, dependency vulnerabilities (no scanner run), container hardening | Out of scope for this iteration | See the roadmap in the README |

## 5. Assumptions

* The host, Docker daemon and the compose network are not compromised.
* Keycloak's signing keys are protected; its realm configuration is trusted.
* System clocks are roughly synchronised (token `exp`/`nbf`).
* Administrators are authenticated individually (no shared admin accounts); the demo accounts violate this and are for demonstration.
