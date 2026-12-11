# ADR-012: Plain-JS UI with sessionStorage tokens (interim)

* Status: accepted as interim; to be superseded by a React + PKCE client (roadmap)
* Date: 2026-12

## Context
A UI was needed to drive approvals, history/diff, simulation, audit verification and relationship checks without adding a build chain.

## Decision
Static HTML + vanilla JS + Bootstrap (CDN) behind nginx, which proxies `/api` (so no CORS in compose). All dynamic text is inserted with `textContent` (never `innerHTML`), so
policy names, audit subjects and server messages cannot inject markup. Tokens live in `sessionStorage` (cleared with the tab) and are refreshed once on 401.

## Consequences
* (+) No build step; small attack surface from dependencies.
* (−) The token is readable by any script on the origin, hence the strict no-`innerHTML` rule; there is no CSP yet.
* (−) Uses the dev **password grant** (R1) until Authorization Code + PKCE lands.
* (−) **Not exercised in a real browser** in this iteration (see README "Not verified").
