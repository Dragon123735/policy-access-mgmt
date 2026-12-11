# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities **privately** using GitHub's
["Report a vulnerability"](../../security/advisories/new) (private security advisory) on this repository.
Do not open a public issue for anything exploitable.

Include what you found, how to reproduce it, and the impact you expect. This is a personal portfolio project maintained
on a best-effort basis: there is no bug bounty and no response-time guarantee.

## Scope and status

This repository is a **reference implementation / portfolio project, not a hardened product**.

* The threat model, mitigations and **known residual risks** are documented in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
  Findings that restate a listed residual risk (R1-R12) are known; improvements to the mitigations are still welcome.
* The development stack ships **demo credentials** (`admin/admin`, `admin2/admin2`, `user/user`, the `pac-service` client secret)
  in `keycloak/realm-pac.json` and `.env.example`. These are intentional, documented as development-only, and not a vulnerability by themselves.
  Never deploy that realm.
* No dependency or container vulnerability scan has been run yet (see the README roadmap).

## Handling secrets

* `.env` is git-ignored and must never be committed; `.env.example` contains development values only.
* `AUDIT_HMAC_KEY` protects the integrity of the audit log: generate a long random value, keep it out of the database and out of database backups.
* If you find a real secret in the history, report it privately and rotate it.
