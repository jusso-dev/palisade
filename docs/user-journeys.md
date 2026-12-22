# End-to-End User Journeys & Console Walkthrough

Palisade includes an automated, zero-dependency browser and REST API end-to-end user-journey suite ([`tools/e2e/user_journeys.mjs`](../tools/e2e/user_journeys.mjs)) driven by real headless Google Chrome via Chrome DevTools Protocol (CDP). It verifies every server-rendered web console view, strict zero-inline CSP headers, CSRF form login and logout, hashed static assets, zero uncaught browser errors, PQL search, hash-chained audit verification, and management API journeys across enforcement, approvals, elevation, developer trust, policy-as-code, integrations, and Essential Eight reporting.

All screenshots below are captured directly from a live seeded `palisade-server` instance (`cargo run -p palisade-server --example demo_console`) by running:

```bash
./tools/e2e/run-local.sh --screenshots-dir docs/screenshots
```

To run the same user-journey suite against an existing Palisade server (for example, a staging or nightly homelab deployment):

```bash
PALISADE_E2E_PASSWORD="<operator-password>" \
PALISADE_E2E_TOKEN="<optional-bearer-token>" \
node tools/e2e/user_journeys.mjs \
  --base-url https://palisade.example:8443 \
  --username e2e-admin
```

`run-local.sh` also passes `--write-journeys`, which approves a request, creates, edits, publishes and deploys a policy, and revokes an exception by clicking through the console. Leave that flag out when the target is a server you care about. The suite always follows every link the console shows, and fails on a dead link, a content security policy violation or a sideways-scrolling page on a phone-sized screen.

---

## Journey 1: Unauthenticated Guard, Strict Security Headers & Sign-In

Unauthenticated requests to `/` or `/dashboard` redirect to `/login`. Every HTML response enforces strict zero-inline Content Security Policy (`default-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, and HSTS. Invalid CSRF tokens on `POST /login` are rejected with `403 Forbidden`.

![Palisade Console Sign-In Screen](screenshots/01-login.png)

---

## Journey 2: Operator Sign-In & Fleet Overview Dashboard

Submitting valid credentials with the double-submit CSRF token issues `__Host-palisade_session` (`Secure; HttpOnly; SameSite=Strict`) and lands on `/dashboard`, showing fleet enforcement coverage, audit gaps, pending approvals, rollout status, server health indicators, and Essential Eight readiness.

![Palisade Fleet Overview Dashboard](screenshots/02-dashboard.png)

---

## Journey 3: Computers, Dynamic Groups & Effective Policy

Operators inspect enrolled Windows workstations and servers on `/computers`, filter by enforcement mode or stale state, and manage hierarchical computer groups and dynamic assignment rules (`/api/v1/groups`, `/api/v1/assignment-rules`).

![Palisade Computers and Fleet Management](screenshots/03-computers.png)

---

## Journey 4: Policies, Static Lint, Simulation & GitOps

Operators author, lock, review, diff, and publish signed policies on `/policies`, backed by static policy analysis (`POST /api/v1/lint`, 52 `PALxxxx` rules with SARIF 2.1.0), corpus simulation (`POST /api/v1/simulations`), and declarative GitOps sync (`/api/v1/gitops-sources`).

![Palisade Policy Management](screenshots/04-policies.png)

---

## Journey 5: File Catalogue, Hash Lookup & Fleet Inventory

The `/files` console view surfaces observed executables, scripts, installers, publishers, prevalence, and approval state, complemented by batch SHA-256 lookup (`POST /api/v1/hashes/query`), fleet inventory search (`GET /api/v1/inventory/search`), and the REST API coverage matrix (`GET /api/v1/catalogue/coverage`).

![Palisade Files and Application Catalogue](screenshots/05-files.png)

---

## Journey 6: Osquery Companion Live Queries

Server-side osquery integration ([ADR 0022](adr/0022-osquery-companion-boundary.md)) lets operators run audited read-only SQL queries and built-in packs across enrolled osquery nodes from `/osquery` without embedding osquery inside `palisade-agent`.

![Palisade Osquery Companion Live Queries](screenshots/06-osquery.png)

---

## Journey 7: Execution Events, PQL Search & Hash-Chained Audit

`/events` provides real-time execution telemetry with Palisade Query Language (PQL) filtering, decision badges (`Blocked`, `Allowed`, `would_block`), publisher, parent process, matched rule, and command-line inspection, paired with tamper-evident RFC 8785 SHA-256 admin audit chain verification (`GET /api/v1/audit/verify`).

![Palisade Execution Events and PQL Search](screenshots/07-events.png)

---

## Journey 8: Approvals Queue, Self-Service & Privilege Elevation

Security operators triage blocked-application requests, exception overrides, and time-boxed windows on `/approvals`, while REST workflows cover JIT elevation grants (`/api/v1/elevation/grants`), offline challenge/response codes (`/api/v1/elevation/challenge-responses/grants`), privilege discovery (`/api/v1/privilege-discovery/applications`), and hash-chained elevation audit verification (`/api/v1/elevation/audit/verify`).

![Palisade Approvals and Exceptions Queue](screenshots/08-approvals.png)

---

## Journey 9: Executive, Essential Eight, Readiness & Agent Health Reports

Palisade generates live compliance and operational dashboards across four reporting views:

### Executive Summary (`/reports/executive`)

![Palisade Executive Summary Report](screenshots/09-reports-executive.png)

### Essential Eight Posture & ISM Controls (`/reports/e8`)

![Palisade Essential Eight Posture Report](screenshots/10-reports-e8.png)

### Enforcement Readiness (`/reports/readiness`)

![Palisade Enforcement Readiness Report](screenshots/11-reports-readiness.png)

### Agent & Fleet Health (`/reports/agents`)

![Palisade Agent and Fleet Health Report](screenshots/12-reports-agents.png)

---

## Journey 10: Settings, Integrations, Message Designer & Branding

Administrators manage RBAC roles, sessions, server health indicators, SIEM/OTLP/Webhook/ITSM integrations, and Developer Workstation controls (audited Dev Mode, Internal Signing CA, CI build signing, and Developer Exception Register) alongside end-user block dialog templates and organisation branding.

### Settings, RBAC & Server Health (`/settings`)

![Palisade Settings and RBAC](screenshots/13-settings.png)

### End-User Message Designer (`/messages`)

![Palisade Message Designer](screenshots/14-messages.png)

### Organisation Branding & Login Banner (`/branding`)

![Palisade Branding Customisation](screenshots/15-branding.png)

---

## Journey 11: Logout & Session Revocation

Submitting the CSRF-protected `/logout` form revokes the active session server-side, clears the `__Host-palisade_session` cookie, and confirms that subsequent navigation to `/dashboard` redirects immediately back to `/login`.
