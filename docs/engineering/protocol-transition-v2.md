# Registry protocol transition contract (internal)

Status: design fixed for the focused local implementation. Production keys and
live deployment remain separate release decisions.

## Immutable package content

Optional `description`, `license`, `repository`, `homepage` and `keywords` are
part of the versioned `vix.package.toml` contained in the SHA-256 package
object. Canonical contract semantics bind every present field into the package
observation digest. An absent field remains absent; catalog indexes and page
rendering do not manufacture it. Existing format-1 contracts remain valid.

## Signing trust

The ordinary Ed25519 signing key authenticates Registry snapshot heads. A
separately pinned Ed25519 recovery public key authenticates a trust manifest.
Only this recovery key may introduce, activate or retire signing keys. The
manifest binds the logical Registry and authority identities, a monotonically
increasing trust generation, the exact active key ID and public key, and its
signature. A signing key, even if compromised, cannot authorize its own
replacement. A new head binds the trust generation; the client verifies the
recovery signature and the matching active key before accepting the head.

Clients persist the greatest accepted trust generation and snapshot sequence.
An older generation, or a different manifest at an accepted generation, is a
rollback/equivocation failure. A key transition must also increase the snapshot
sequence. The recovery operator signs an explicit transition off line; the
Registry only publishes that authorized transition. Recovery after signing-key
compromise uses the independently held recovery key to activate a new signing
key and retire the compromised key. Existing immutable objects remain valid
under their verified content hashes; new online observations require the new
head. An offline client cannot learn a transition or revocation it has not
received. A compromised recovery key requires an out-of-band client trust
reset, never an in-band signature from the compromised key.

Legacy protocol-v1 private Registry configurations with directly pinned
signing keys remain supported. They do not silently acquire recovery semantics
or accept an unpinned replacement key.

The wire manifest remains at
`metadata/v1/registries/{registry-id}/trust.toml` and has `format = 1`,
`registry-id`, `authority-id`, positive `generation`, `active-key-id`,
`signature`, and 1–32 sorted `[[keys]]` records with `id` and lowercase
hex-encoded Ed25519 `public-key`. The `signature` is the recovery key's Ed25519
signature over the canonical `VIX-REGISTRY-TRUST-v1` payload. The backend
configuration supplies `trust-manifest-file` and `recovery-public-key-file`
together. The CLI trust configuration adds a `[[recovery-key]]` entry containing
`authority-id`, `algorithm = "ed25519"`, and the recovery public key hex.
`registry_server --sign-trust UNSIGNED.toml RECOVERY_PRIVATE.raw` signs an
explicit manifest off line and prints only the signature. It does not create
production keys. The active signing private key must match the selected public
key. `head.toml` format 2 binds the trust generation into its Ed25519 payload.
Generation files are written immutably; the mutable current trust path is
published only after the authorized manifest is verified.

For a planned rotation, add the new public key in a recovery-signed generation
while retaining the current key, then activate the new key and private signing
file in a later or the same authorized generation. Restarting the Registry
commits a new format-2 head under that key. Retire the old public key only
after that head is durably committed; a following generation removes it.
Clients that have accepted the new generation reject an older trust manifest
or a changed manifest at the same generation. A compromised active signing key
cannot forge the recovery signature; the recovery operator publishes a higher
generation with a replacement key. A previously offline client may still
accept old data until it receives the new authenticated state. The recovery
public key is an independent distribution trust anchor and must be reviewed
and provisioned before production use.

## Version lifecycle

`published` is the default state for old observations. A version may move to
`deprecated`, `yanked`, or `revoked`; `revoked` is terminal. Each transition has
a required reason and produces a new signed snapshot without replacing package
content. `Hidden` is an independent catalog visibility flag.

Deprecated versions remain resolvable and produce a warning. Yanked versions
are excluded from ordinary new compatible selection; an existing exact lock
may continue to use its verified content. Explicit exact requirements remain
available with a warning so that older reproducible builds can be restored.
Revoked versions are rejected for new resolution, exact requests and locks once
the client has authenticated the revocation. The client persists known revoked
identities in the trusted Registry state, so later offline installation also
rejects them. Offline clients may reuse an earlier authenticated lock and
object only if they have not learned the revocation; they cannot claim current
revocation knowledge. The publisher owner or maintainer may deprecate or yank;
only an administrator may revoke. The authenticated API is `PUT
/api/v1/packages/{publisher}/{package}/versions/{version}/lifecycle` with JSON
`{"state":"deprecated|yanked|revoked|published","reason":"..."}`. Session
authorization, Origin and CSRF checks apply. An intent audit record containing
the actor and reason is durable before the signed snapshot is committed; a
successful transition adds a completion record. If the process fails between
the head commit and that second record, the signed snapshot is authoritative
and the intent record remains available for investigation.

The legacy digest object URL remains content-addressed and may serve a known
object without package/version attribution. The attributed version download
route rejects authenticated revoked versions. Offline clients must use their
local authenticated revocation state; no online revocation freshness is
promised when disconnected.
