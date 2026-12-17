# Official Vix Registry

The Registry is a C++20 application built with Rix and the native Vix Toolchain. It serves signed, immutable protocol-v1 package metadata and content, plus a GitHub-authenticated publisher platform and a public catalog. It is locally functional and has **not** been deployed or live production-qualified.

## Build and local validation

The native manifest and lock pin the unified Rix Git package at commit `67440a5e4092555f61aa04dd1dedd4779a380c1c`. No Rix source, submodule, CMake project or Ninja workflow is embedded here.

```sh
vix install
vix build registry_server -r
vix test
RIX_GIT_MIRROR=/path/to/rix-git-mirror /usr/bin/python3.12 tests/registry_e2e.py
/usr/bin/python3.12 tests/platform_auth_e2e.py
/usr/bin/python3.12 tests/deployment_backup.py
python3 tests/deployment_syntax.py
REGISTRY_ONLINE_BACKUP_FIXTURE=1 REGISTRY_STORAGE_FIXTURE=1 \
  RIX_GIT_MIRROR=/path/to/rix-git-mirror /usr/bin/python3.12 tests/registry_e2e.py
REGISTRY_ONLINE_BACKUP_FIXTURE=1 REGISTRY_BACKUP_RACE_FIXTURE=1 \
  RIX_GIT_MIRROR=/path/to/rix-git-mirror /usr/bin/python3.12 tests/registry_e2e.py
RIX_GIT_MIRROR=/path/to/rix-git-mirror /usr/bin/python3.12 tests/online_backup_s3.py
```

The integration fixture builds and runs outside the Vix Toolchain with the executable's sibling `.vix-runtime` directory, a local HTTPS certificate, generated Ed25519 key and isolated data. Its Git rewrite is private to the fixture; the committed manifest and lock contain only the canonical Rix URL and content digest. `tests/platform_auth_e2e.py` uses a local GitHub HTTPS fixture. Set `VIX_CLI_UNDER_TEST` to a candidate CLI to include browser-assisted publication and attributed acquisition; no production GitHub credentials are required for fixture tests.
The S3 fixture additionally requires `tests/requirements-s3.txt`, `rclone`, and a local Moto server. It exercises encrypted upload, reuse, retention, tamper rejection and populated restoration through an S3-compatible API. It does not establish live Cloudflare R2 compatibility.

## Data and authority

The private data root contains canonical P10O objects under `objects/sha256`, immutable signed metadata snapshots under `metadata/v1`, a mutable signed `head.toml` and `platform.sqlite`. The signed head is committed last. It remains the sole version authority. SQLite stores accounts, sessions, publisher roles, invitations, scoped access tokens, temporary browser grants, catalog timestamps and download aggregates. Startup verifies signed metadata and content, then reconciles catalog rows. A SQLite catalog failure after a signed publication cannot retroactively roll the signed head back.

A publication verifies the package identity, embedded `vix.package.toml` semantics, P10O framing and SHA-256 digest. It writes private temporary files, syncs immutable objects and metadata, and atomically replaces the signed head last. Existing versions cannot be replaced. One writer process per data root is supported. `libsqlite3.so.0` is an OS runtime requirement; TLS and cryptography use the managed Vix SDK deployment libraries.

## Public package protocol

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health`, `/ready` | Liveness and storage readiness |
| POST | `/packages` | Bounded bearer-authenticated protocol-v1 publication |
| GET | `/metadata/v1/registries/{id}/head.toml` | Signed authority head |
| GET | `/metadata/v1/registries/{id}/trust.toml` | Recovery-signed signing-key manifest when configured |
| GET | `/metadata/v1/registries/{id}/snapshots/{sequence}/sha256/{digest}/snapshot.toml` | Immutable snapshot |
| GET | `/metadata/v1/registries/{id}/snapshots/{sequence}/sha256/{digest}/publishers/{publisher}/packages/{name}.toml` | Immutable release observation |
| GET | `/objects/sha256/{prefix}/{digest}` | Protocol-v1 content address, retained for compatibility |
| GET | `/api/v1/catalog` | Search, sort and paginate public packages |
| GET | `/api/v1/catalog/publishers/{name}` | Public publisher profile and totals |
| GET | `/api/v1/catalog/{publisher}/{package}` | Package details, versions, README, dependencies and history |
| GET | `/api/v1/catalog/{publisher}/{package}/versions/{version}` | Version details |
| GET | `/api/v1/catalog/{publisher}/{package}/versions/{version}/download` | Attributed, verified artifact download |
| PUT | `/api/v1/packages/{publisher}/{package}/versions/{version}/lifecycle` | Authorized signed lifecycle transition |
| GET | `/api/v1/stats` | Registry-wide package, version, publisher and download totals |

`GET /api/v1/catalog` accepts `q`, `publisher`, `page` and `sort=popular|recent|updated`. Page size is 20. Optional description, SPDX expression, repository, homepage and keywords come from the version's verified `vix.package.toml`; absent declarations remain absent. Search includes declared descriptions and keywords. README and license text are bounded to 64 KiB and 32 KiB. Legacy releases without publication timestamps show an unknown date. Catalog visibility moderation never edits signed metadata.

A completed download is counted only after the attributed response finishes. Legacy digest requests, failed or incomplete transfers, metadata requests and local cache reuse do not count. Counts are per package and version, not unique users. A completed response proves transport completion, not later application consumption. Daily totals are durable in SQLite. Content shared by multiple references is attributed to the selected package-version route only.

## Authentication and publisher APIs

GitHub is the only identity provider. `GET /auth/github/start` and `/auth/github/callback` implement OAuth state and immutable numeric GitHub ID login. `GET /api/v1/me` returns account and CSRF metadata; `POST /api/v1/logout`, `GET /api/v1/sessions` and `DELETE /api/v1/sessions/{id}` manage sessions. Session and OAuth cookies are Secure, HttpOnly, host-only and SameSite=Lax. Browser mutations require the configured exact Origin and a CSRF header. GitHub credentials and access tokens never reach frontend JavaScript.

`/api/v1/publishers`, `/api/v1/publishers/{name}`, `/api/v1/publishers/{name}/members`, `/api/v1/publishers/{name}/invitations` and `/api/v1/invitations` cover publisher creation, profile, invitation and membership. Owners manage profiles and membership; maintainers publish and create scoped tokens; members may inspect membership. Last-owner removal is rejected. Reserved official names require the verified administrator GitHub identity. Organization invitations accept a GitHub username, resolve it through GitHub, and bind acceptance to the immutable account ID. A GitHub username alone does not grant an existing publisher.

`GET/POST /api/v1/tokens` and `DELETE /api/v1/tokens/{id}` manage expiring, scoped publication tokens. Raw values are shown once; only verification hashes are stored. `POST /api/v1/authorizations`, `POST /api/v1/authorizations/poll`, and `/api/v1/authorizations/{code}` approval/denial endpoints implement a ten-minute browser-assisted CLI grant. The user code is separate from the secret poll credential. A grant is bound to Registry, publisher, package, version and digest and can be consumed once.

Administrative endpoints under `/api/v1/admin` require the configured administrator identity. They provide account suspension with session/token revocation, discovery visibility controls and recent audit records. Hiding a package removes it from public catalog pages without changing cryptographic lifecycle. Publisher owners and maintainers may deprecate or yank a version; only administrators may revoke it. Each change includes a reason and updates the signed snapshot. Revocation is terminal and blocks acquisition once authenticated by the client. Package content remains immutable.

An optional recovery-signed trust manifest authorizes the active Ed25519 signing key and its rotation. The recovery public key must be pinned separately by clients; the Registry signing key cannot authorize its own replacement. See the [internal transition contract](docs/engineering/protocol-transition-v2.md) for the exact format and rollback policy. Production signing and recovery keys are not present in this repository.

## Operating boundaries

The initial service uses a single writer, SQLite WAL, a private local filesystem and bounded Rix server resources. Default publication JSON is at most 8 MiB (configurable up to 32 MiB), with publisher package, version and logical byte quotas. Publication and lifecycle admission check configurable free-space headroom before writing; this is not a filesystem reservation. Download endpoints hash objects incrementally before streaming them; startup reconciliation still reads one bounded publication object at a time to extract metadata. OAuth and CLI authorization have local fixture validation only. The short-code throttle is process-local; distributed abuse control and multi-writer replication are not implemented. Signing-key rotation is locally validated with isolated test keys; live recovery is not qualified. The first release does not collect client IP addresses for download statistics.

See [deployment preparation](deploy/README.md), the [configuration template](deploy/registry.production.toml.example) and the [engineering work record](docs/engineering/platform-work.md) for exact remaining steps and qualification boundaries.
