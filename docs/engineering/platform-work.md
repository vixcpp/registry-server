# Registry platform work record

The signed protocol-v1 metadata head and immutable P10O objects remain the package-version authority. SQLite stores application identity, permissions, transient grants, catalog timestamps and download aggregates. Catalog rows are reconciled from the signed head on startup. A database failure after a signed publication cannot roll that publication back; reconciliation restores its catalog row on restart.

| Area | State | Evidence or remaining work |
| --- | --- | --- |
| Vix Developer Experience baseline | Validated | Active `3.0.0-dev.3651a771`; CLI 124/124, SDK 71/71, installed native 41/41 and standalone 45/45. |
| GitHub OAuth and sessions | Locally validated | Isolated HTTPS GitHub fixture, state replay rejection, secure host-only cookies, CSRF and logout. Live GitHub credentials remain unavailable. |
| Publisher roles and invitations | Locally validated | Personal and organization publishers, role transfer, invitation acceptance and last-owner guard in `platform_auth_e2e.py`. |
| Scoped access tokens and browser grants | Locally validated | Hash-only token and grant storage, expiration/revocation, approval/denial and one-use grant tests. CLI and frontend use remain pending. |
| Catalog and downloads | In progress | Catalog is derived from signed releases; attributed object route increments daily counters only after complete response transmission. Existing digest URL stays compatible and is unattributed. Optional package information and CLI attributed acquisition remain pending. |
| Frontend | Pending | Complete rewrite required. |
| Official CLI integration | Pending | Production trust key cannot be supplied until generated. The CLI must fail closed without a trusted key. |
| Administration and deployment | Pending | VPS, production credentials, DNS and Vercel remain external prerequisites. |

## Current validation

- Native Release Registry build with the Git-pinned Rix package; no CMake or Ninja.
- `vix test`: database contract 1/1.
- Local OAuth fixture: account, session, publisher, membership, token and browser-grant workflow passed.
- Registry protocol end to end: publication, signed resolution, transitive dependency, integrity rejection, native compilation, offline reuse and restart passed. The same test verifies catalog listing, version details and one attributed download.

## Boundaries

- Successful download means the complete artifact response was accepted by the transport. It does not prove that an application consumed it after delivery.
- Legacy digest URLs cannot attribute a shared content digest to a single package and are not counted.
- GitHub OAuth has fixture validation only. No production credentials, signing key or public infrastructure exists yet.
