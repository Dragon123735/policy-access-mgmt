# ADR-012: Plain-JS UI with sessionStorage tokens (interim)

* Status: accepted as interim; to be superseded by a React + PKCE client (roadmap)
* Date: 2026-12

## Context
A UI was needed to drive approvals, history/diff, simulation, audit verification and relationship checks without adding a build chain.

## Decision
Static HTML + vanilla JS + Bootstrap (CDN) behind nginx, which proxies `/api` (so no CORS in compose); nginx also proxies Keycloak's token endpoint only (`/auth/token`), so login is same-origin too and the rest of Keycloak is not exposed on that port. nginx forwards the full `Host` (with port) so the API's CORS check treats these calls as same-origin on any host name. All dynamic text is inserted with `textContent` (never `innerHTML`), so
policy names, audit subjects and server messages cannot inject markup. Tokens live in `sessionStorage` (cleared with the tab) and are refreshed once on 401.

## Consequences
* (+) No build step; small attack surface from dependencies.
* (−) The token is readable by any script on the origin, hence the strict no-`innerHTML` rule; there is no CSP yet.
* (−) Uses the dev **password grant** (R1) until Authorization Code + PKCE lands.
* (−) Exercised in a real browser only by a scripted happy-path walkthrough (README "Screenshots"); no regression suite, no adversarial XSS testing.
