# Registry platform work record

The signed protocol-v1 metadata head and immutable P10O objects remain the package-version authority. SQLite stores application identity, permissions, transient grants, catalog timestamps and download aggregates. Catalog rows are reconciled from the signed head on startup. A database failure after a signed publication cannot roll that publication back; reconciliation restores its catalog row on restart.

| Area | State | Evidence or remaining work |
| --- | --- | --- |
| Vix Developer Experience baseline | Validated | X2 completed at `3.0.0-dev.3651a771`; official Registry integration is active as `3.0.0-dev.e755b382`. CLI 124/124, installed native 41/41 and standalone 45/45. |
| GitHub OAuth and sessions | Locally validated | Isolated HTTPS GitHub fixture, state replay rejection, secure host-only cookies, CSRF and logout. Live GitHub credentials remain unavailable. |
| Publisher roles and invitations | Locally validated | Personal and organization publishers, role transfer, invitation acceptance and last-owner guard in `platform_auth_e2e.py`. |
| Scoped access tokens and browser grants | Locally validated | Hash-only expiring tokens and grants, approval, denial, expiry, replay rejection, browser grant and CI-token publications with the installed CLI, and revoked/expired token publication rejection in the HTTPS fixture. Live GitHub authentication remains untested. |
| Catalog and downloads | Locally validated | Signed-state reconciliation, bounded README/license extraction, search and version pages, attributed daily counts and CLI acquisition; digest URL remains compatible and unattributed. Declared version-specific description, SPDX expression, repository, homepage and keywords are exposed without inference. |
| Frontend | Built and locally integrated | Complete TypeScript/Vue rewrite with public pages, dashboard, authorization and administration. `vue-tsc` and Vite production build pass; headless Chrome renders a real published package through the local HTTPS API. Authenticated browser behavior is covered through backend HTTPS API fixtures, not a full live browser campaign. The old generated package index is excluded from distribution. |
| Official CLI integration | Locally validated | Official HTTPS route, interactive browser-assisted publication, CI token environment, attributed acquisition with digest fallback, and missing-trust fail-closed behavior. Real production Ed25519 key is unavailable. |
| Administration and deployment | Prepared | Suspension, discovery hiding and audit fixture passed. Single-VPS systemd/Nginx templates, Vercel configuration and cold backup/restore scripts are present. VPS, production credentials, DNS, public Rix Git revision and Vercel remain external prerequisites. |
| Signing trust transition | Implemented; locally validated | Recovery-signed trust manifest, generation and head binding, planned signing-key rotation and retirement, old-key forgery rejection, client rollback memory. Independent production recovery key and live rollover remain prerequisites. |
| Package lifecycle | Implemented; locally validated | Signed deprecation, yanking and terminal revocation with reasons; publisher and administrator controls, audit intent and completion, client selection and known offline revocation rejection. An offline client cannot discover an unseen revocation. |

## Current validation

- Native Release Registry build with the Git-pinned Rix package; no CMake or Ninja.
- `vix test`: database contract 1/1, including the prior-schema migration.
- Local OAuth fixture: account, session, publisher, membership, token, browser-grant approval/denial/expiry, CI token publication, revoked/expired token rejection and replay workflow passed with the installed Release CLI.
- Registry protocol end to end: publication, signed resolution, transitive dependency, integrity rejection, native compilation, offline reuse and restart passed. The same test verifies catalog search, publisher and Registry totals, version details, attributed CLI acquisition, exclusion of an interrupted 5 MiB transfer from download counts, and a mismatched embedded contract rejection.
- Cold backup/restore fixture passed verified restoration, tamper rejection and preservation of existing destinations.
- Vix CLI settled full suite 124/124. An initial parallel run had one isolated interactive test failure (123/124); the test passed alone and in the repeat full suite.
- Frontend TypeScript typecheck and Vite build passed. Headless Chrome rendered the production shell and, in the optional integrated fixture, a real package description and Vix installation command from the local HTTPS API.
- The matching optimized Release Vix CLI and full eight-component SDK are active as `3.0.0-dev.e755b382`; nine SDK artifact hashes match metadata. The previous complete `3.0.0-dev.3651a771` stage was run before activation and remains rollback. The installed CLI passed browser-grant and Registry lifecycle fixtures; native SDK 41/41 and standalone SDK 45/45 passed. Rix `vix test` passed 1/1 with the new command.

## Boundaries

- Successful download means the complete artifact response was accepted by the transport. It does not prove that an application consumed it after delivery.
- Legacy digest URLs cannot attribute a shared content digest to a single package and are not counted.
- GitHub OAuth has fixture validation only. No production credentials, signing key or public infrastructure exists yet.
- Protocol-v1 package publication and immutable objects remain compatible. The format-2 signed head adds recovery-authorized signing trust; per-release authenticated lifecycle state and optional package metadata are extension fields. Clients with only a legacy pinned key retain the old trust model and cannot silently accept a rotated key.
- The recovery key is an independently distributed trust anchor. Production keys have not been created. A compromised recovery key requires an out-of-band client trust reset. Offline clients can enforce only revocations already authenticated and retained locally. The legacy digest object route remains available without package-version attribution.
- The audit intent is committed before a lifecycle head change. If a process fails after the signed head commit but before the completion record, the intent and signed state remain; operator review is needed to reconcile the completion record. SQLite and immutable filesystem objects do not form one transaction.

## Final protocol addition qualification

Implementation commits: backend `88bb974ed5da4af8aaf6256ab9b6e67575a06385`, Vix CLI `22d23bede0cb1c30561db473a6928a666cd0425a` pinned by root `be8f75772195b24b275cbb192f73d8656a7de736`, and frontend `cc3eb057be66d4d1e4236a14a237a4009dfafc59`. Rix remains unchanged. The new Release CLI and complete SDK are active as `3.0.0-dev.be8f7577` at the user-local `dev-stage-be8f7577`; `dev-stage-e755b382` was verified with a Files consumer and remains rollback. The installed SDK contains eight components and nine matching artifact hashes. Source CLI CTest passed 124/124; installed native and standalone SDK workflows passed 41/41 and 45/45. Backend Release `vix test` passed 1/1. The Registry end-to-end and OAuth fixtures passed with the staged Release CLI, including publication, browser authorization, token workflows, signed metadata, rotation, lifecycle permission and revocation, native compilation, offline reuse, and live frontend package rendering. Frontend TypeScript/Vite build and cold backup/restore passed. No live GitHub, production-key or VPS qualification is claimed.
- SQLite and immutable filesystem objects do not form one transaction; the signed head is committed last and catalog reconciliation repairs derived rows on restart. A single active writer per data root is required.
