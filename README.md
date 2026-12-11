# Official Vix Registry

The Registry is an independent C++20 application built with Rix and the native
Vix Toolchain. This initial service implements the Vix Registry client's
protocol-v1 publication, signed metadata and immutable package-object
contracts for a single local authority. It is functionally validated on the
installed Linux Vix `3.0.0-dev.75ce7571` baseline. It has not been deployed
or qualified as a public service.

## Build

The native manifest has one Git requirement on Rix commit `c34c1d0`, one
`rix` package export, and a locked content digest. No Rix source or submodule
is copied into this project. The manifest records the canonical Rix Git URL.
That commit is currently local and deliberately has not been pushed. Until
it is available at that URL, a developer can use a local Git mirror rewrite
in their own Git configuration; the integration test accepts
`RIX_GIT_MIRROR` for exactly that purpose. The committed manifest and lockfile
contain no local dependency path.

```sh
vix build registry_server -r
```

This Engine-native build invokes neither CMake nor Ninja. The executable
links Vix-managed OpenSSL for HTTPS and Ed25519/SHA-256 operations. For
independent execution, copy the executable and its sibling `.vix-runtime`
directory together. The integration workflow does so and runs the service
without Vix or compiler executables on `PATH`.

## Local configuration

Create a private Ed25519 key pair with the built executable:

```sh
vix run registry_server -r -- --generate-key authority.key authority.pub
```

The private file is 32 raw bytes with mode `0600`; the public file is 32 raw
bytes. Generate a TLS certificate and private key that identify `localhost`,
then put their paths in a local configuration file. `registry.example.toml`
shows the required fields. Export the publisher token environment variable
named there before starting the service. Keep the signing key, TLS private
key, publisher token and data root outside the repository and inaccessible to
other local users. The service rejects group- or world-accessible private
keys and sets the data root to mode `0700`.

```sh
VIX_REGISTRY_ACME_TOKEN='a-long-random-token' \
  vix run registry_server -r -- /path/to/registry.toml
```

The server binds `127.0.0.1` and serves HTTPS on the configured port. It
accepts SIGINT/SIGTERM for cooperative shutdown. It has one process-local
writer; do not start two instances against the same data root. Its file tree
is trusted storage and must not be writable by untrusted users. Use a
trusted HTTPS certificate and configure each Vix client with the matching
Ed25519 public key; the client verifies the signature, metadata digests and
downloaded object digest. Credentials and private keys are never returned by
HTTP endpoints.

## Protocol-v1 endpoints

| Method | Path | Result |
| --- | --- | --- |
| GET | `/health` | `{"status":"ok"}` |
| POST | `/packages` | Bearer-authenticated `vix-package-publication-v1` JSON; `accepted`, `already_exists_same_content`, `unauthorized`, `version_conflict`, `content_mismatch`, `invalid_package` or `registry_error` status |
| GET | `/metadata/v1/registries/{id}/head.toml` | Signed Ed25519 head |
| GET | `/metadata/v1/registries/{id}/snapshots/{sequence}/sha256/{digest}/snapshot.toml` | Immutable snapshot manifest |
| GET | `/metadata/v1/registries/{id}/snapshots/{sequence}/sha256/{digest}/publishers/{publisher}/packages/{name}.toml` | Immutable package release observation |
| GET | `/objects/sha256/{first-two-hex}/{remaining-hex}` | Immutable canonical P10O package object, streamed as binary |

`POST /packages` uses Rix's bounded streaming request route. The existing
client sends base64 P10O content inside JSON, so publication still requires a
bounded in-memory JSON document and decoded object; the default total request
ceiling is 8 MiB, configurable up to 32 MiB. Downloads use Rix's file
response and bounded chunks. This protocol has no separate binary upload
endpoint. A token is associated with one publisher; a mismatched body
publisher is rejected. Malformed identities, versions, contracts, framing,
base64 or canonical content cannot update the signed head.

## Persistence and publication order

The data root holds content-addressed objects under `objects/sha256`,
immutable metadata snapshots under `metadata/v1`, and one mutable signed
`head.toml`. A publication checks the package contract, canonical P10O
framing and SHA-256 digest before storage. Under one process mutex it writes
the object and immutable metadata with private temporary files, syncs them,
then atomically replaces the signed head last. A failed publication may leave
an unreachable immutable object, but cannot announce its version. Existing
versions are immutable; identical publications are idempotent. Startup reads
the signed head and reconstructs releases only after checking snapshot,
observation and object digests. Corrupt published objects are rejected when
requested and cannot be included in a new head.
If a storage error occurs near head replacement, the process reloads the
visible signed state before permitting another publication. If that reload
fails, it refuses further package reads and writes with a structured Registry
error.

This filesystem design needs no database, queue or external metadata server.
It assumes one writer, a local filesystem with working atomic rename/link and
`fsync`, secure backups of the signing key, and an operator-controlled data
root. Key rotation, multi-writer replication, garbage collection, publisher
enrolment, token revocation and public deployment operations remain future
work. The service does not yet provide metrics or rate limiting beyond Rix's
bounded admission, handler capacity and request deadline.

## Reproduce the ecosystem workflow

```sh
RIX_GIT_MIRROR=/path/to/local/rix/git/repository \
  python3 tests/registry_e2e.py
```

The test creates an isolated TLS authority and publisher, builds with CMake
and Ninja replaced by failing commands, then uses the installed `vix` CLI to
publish two versions and a package with a transitive Registry dependency,
select a compatible version, verify signed metadata, download content, build
and run native consumers, reuse the packages offline,
and restart from persisted state. It also checks unauthorized and malformed
publications, immutable-version conflict, corrupt-object rejection and bad
metadata-signature rejection. No public Registry or release is published.
