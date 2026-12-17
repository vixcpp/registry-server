# Single-VPS deployment preparation

These files prepare the service; they do not deploy it. The Rix Git revision in `vix.lock` is published on the canonical remote. Production signing material and GitHub OAuth credentials are not in this repository. The actual VPS, DNS and Vercel state must be checked by the operator; local fixture results do not establish it.

## 1. Build and stage

On a trusted Linux x86-64 build host with the validated Vix CLI and complete SDK:

```sh
vix install
vix build registry_server -r
```

Inspect the selected Release artifact under `.vix/build/<build-id>/backend/registry_server`. Stage that exact executable and its sibling `.vix-runtime` directory together in a versioned directory such as `/opt/vix-registry/releases/<registry-commit>/`. The Rix and Vix native build needs neither CMake nor Ninja. The deployed executable needs OS runtime libraries, `libsqlite3.so.0`, and the managed libraries in `.vix-runtime`; it needs no Vix CLI or compiler at run time. Verify with `ldd`, `readelf -d` and an isolated run before activating the version. Keep previous release directories for rollback.

After obtaining the VPS and a trusted build artifact, replace `<registry-commit>` and `<artifact-dir>` with the verified values:

```sh
sudo useradd --system --home-dir /var/lib/vix-registry --shell /usr/sbin/nologin vix-registry
sudo install -d -m 0700 -o vix-registry -g vix-registry /var/lib/vix-registry /etc/vix-registry
sudo install -d -m 0755 /opt/vix-registry/releases/<registry-commit>
sudo install -m 0755 <artifact-dir>/registry_server /opt/vix-registry/releases/<registry-commit>/registry_server
sudo cp -a <artifact-dir>/.vix-runtime /opt/vix-registry/releases/<registry-commit>/.vix-runtime
sudo install -d -m 0755 /opt/vix-registry/releases/<registry-commit>/ops
sudo install -m 0755 deploy/online_backup.py /opt/vix-registry/releases/<registry-commit>/ops/online_backup.py
sudo install -m 0755 deploy/registry_status.py /opt/vix-registry/releases/<registry-commit>/ops/registry_status.py
sudo chown -R root:root /opt/vix-registry/releases/<registry-commit>
ldd /opt/vix-registry/releases/<registry-commit>/registry_server
readelf -d /opt/vix-registry/releases/<registry-commit>/registry_server
```

Run the executable from this release directory with a disposable local configuration before switching `current`; verify that every managed library resolves inside the copied `.vix-runtime` tree. The production service uses the same artifact and runtime tree.

Create a dedicated unprivileged `vix-registry` system user. Make `/var/lib/vix-registry` and `/etc/vix-registry` mode `0700`, owned by that user. The signing and backend TLS private keys must be regular files with mode `0600`. The service always listens on `127.0.0.1:8443`; never expose that port through the firewall. Install `deploy/vix-registry.service` in `/etc/systemd/system/`, `deploy/nginx-api.conf` in the Nginx site configuration and a filled copy of `deploy/registry.production.toml.example` in `/etc/vix-registry/registry.toml`.

Generate a new production signing key with the staged executable:

```sh
registry_server --generate-key /etc/vix-registry/signing.raw /etc/vix-registry/signing.pub
```

Run the command as the service user in the private configuration directory. Keep `signing.raw` out of Git and backups accessible to untrusted users. Use a stable, unique production `key-id`; do not use fixture keys. The signed metadata key is distinct from the HTTPS certificate key.

Generate an internal TLS certificate with a `localhost` subject alternative name for the backend, keep its private key under `/etc/vix-registry`, and set its paths in the config. Obtain a publicly trusted TLS certificate for `api.registry.vixcpp.com` at Nginx. The sample proxy verifies the backend certificate using `proxy_ssl_verify on`, `proxy_ssl_trusted_certificate` and `proxy_ssl_name localhost`; update paths if the certificate layout differs. [Nginx's proxy TLS directives](https://nginx.org/en/docs/http/ngx_http_proxy_module.html) document these checks.

For a single-node internal proxy certificate, one reproducible option is:

```sh
sudo -u vix-registry openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 365 \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -keyout /etc/vix-registry/backend.key -out /etc/vix-registry/backend.pem
sudo chmod 0600 /etc/vix-registry/backend.key
```

Renew it before expiry and restart Nginx and the backend after renewal. The public API certificate is separate and must be issued for `api.registry.vixcpp.com` through the VPS operator's ACME process.

## 2. Secrets and identity

Create `/etc/vix-registry/environment` with mode `0600`:

```text
VIX_REGISTRY_GITHUB_CLIENT_ID=<production OAuth app client ID>
VIX_REGISTRY_GITHUB_CLIENT_SECRET=<production OAuth app secret>
```

Set `administrator-github-username` in `registry.toml` to the operator's GitHub login. On first startup the backend resolves it through GitHub and stores the immutable account ID in SQLite. A later username change is accepted only when GitHub resolves it to that same ID; a different account stops startup. Existing `administrator-github-id` configuration remains supported. If both fields are set, they must identify the same account. The first signer is never automatically an administrator. The backend stores sessions and tokens by hash; raw access tokens are shown only once. The OAuth app's homepage is `https://registry.vixcpp.com` and its exact callback URL is `https://api.registry.vixcpp.com/auth/github/callback`. Request no extra GitHub scopes. [GitHub's OAuth app setup](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/creating-an-oauth-app) requires the callback URL to be configured.

To replace the administrator with a different GitHub account, stop the service and back up SQLite through the documented backup procedure. Then run this transaction on the stopped service database as the service user:

```sh
sudo -u vix-registry sqlite3 /var/lib/vix-registry/platform.sqlite <<'SQL'
BEGIN IMMEDIATE;
UPDATE sessions SET revoked_at=strftime('%s','now') WHERE account_id IN
  (SELECT id FROM accounts WHERE github_id=(SELECT github_id FROM administrator_identity WHERE singleton=1));
UPDATE access_tokens SET revoked_at=strftime('%s','now') WHERE owner_id IN
  (SELECT id FROM accounts WHERE github_id=(SELECT github_id FROM administrator_identity WHERE singleton=1));
UPDATE accounts SET administrator=0 WHERE github_id=(SELECT github_id FROM administrator_identity WHERE singleton=1);
DELETE FROM administrator_identity WHERE singleton=1;
COMMIT;
SQL
```

Change the configured username or ID, start the service, and verify the newly persisted ID before accepting traffic. Do not rename a username to transfer this authority.

The backend allows only `https://registry.vixcpp.com` as a browser origin. Keep `public-origin`, `api-origin`, the Vercel domain and OAuth callback aligned. For local development, use HTTPS Vite and HTTPS localhost API on different ports with the same trusted local certificate authority; use `[web] development=true` only in an isolated local config to override GitHub fixture endpoints. Do not carry development overrides into production.

Install the filled configuration and environment with private file modes, then check that all placeholders are gone:

```sh
sudo install -m 0600 -o vix-registry -g vix-registry registry.toml /etc/vix-registry/registry.toml
sudo install -m 0600 -o vix-registry -g vix-registry environment /etc/vix-registry/environment
sudo grep -nE 'replace-with|<production|administrator-github-id = 0' /etc/vix-registry/registry.toml /etc/vix-registry/environment
```

The final `grep` command must find no placeholders. Supply the GitHub administrator username and the two OAuth secrets through the indicated files; keep both files out of Git.

## 3. DNS, proxy and frontend

Create an A and, if applicable, AAAA record for `api.registry.vixcpp.com` pointing to the VPS. Allow inbound 22 (restricted operational access), 80 and 443; reject inbound 8443. Include `deploy/nginx-http.conf` once inside the main Nginx `http {}` block before the API site, then install `deploy/nginx-api.conf`. The HTTP snippet defines bounded per-address request and connection zones and logs only a fixed route category, status, method, latency and byte count; it omits IPs, URLs and query strings. The API site uses `$remote_addr` for its forwarded address, so an arbitrary client-supplied `X-Forwarded-For` chain is not promoted to an identity. If Cloudflare proxies the hostname, configure and maintain Nginx's trusted real-IP ranges explicitly before relying on per-client limits; otherwise the limiter sees proxy addresses. Keep the Nginx publication body limit aligned with the configured Registry JSON limit. Configure Nginx with the public certificate, verify `nginx -t`, then enable the service and Nginx. Check:

```sh
curl --fail https://api.registry.vixcpp.com/health
curl --fail https://api.registry.vixcpp.com/ready
ss -ltn
journalctl -u vix-registry -n 100 --no-pager
```

Create a Vercel project from `registry-web`, set `VITE_REGISTRY_API_URL=https://api.registry.vixcpp.com` for production and build with `npm run build`. Add `registry.vixcpp.com` in the Vercel domain settings and use the exact DNS record Vercel displays for that project. Do not hardcode a generic CNAME target; [Vercel's domain setup](https://vercel.com/docs/domains/working-with-domains/add-a-domain) describes the project-specific record. The frontend contains no OAuth secret or signing key.

After installing the public certificate and checking the proxy paths, activate and observe the service:

```sh
sudo install -m 0644 deploy/vix-registry.service /etc/systemd/system/vix-registry.service
sudo install -m 0644 deploy/nginx-http.conf /etc/nginx/conf.d/vix-registry-http.conf
sudo install -m 0644 deploy/nginx-api.conf /etc/nginx/sites-available/vix-registry-api
sudo install -m 0644 deploy/vix-registry-nginx.logrotate /etc/logrotate.d/vix-registry-nginx
sudo ln -s /etc/nginx/sites-available/vix-registry-api /etc/nginx/sites-enabled/vix-registry-api
sudo nginx -t
sudo systemctl daemon-reload
sudo ln -s /opt/vix-registry/releases/<registry-commit> /opt/vix-registry/current.new
sudo mv -Tf /opt/vix-registry/current.new /opt/vix-registry/current
sudo systemctl enable --now vix-registry
sudo systemctl reload nginx
```

Check the distribution's actual executable and runtime paths before this step. The Nginx site symlink command assumes a Debian-style `sites-available` layout; adapt the site installation path on distributions with another layout. Keep port 8443 loopback-only and blocked by the VPS firewall.

## 4. Production trust bootstrap

The production signing key has not been generated. Vix therefore includes the official HTTPS route but no fabricated trusted key. Package acquisition fails closed until each client is given the verified public key. After generation, verify and publish the 32-byte public key through an independent authenticated channel, then install a configuration such as `~/.config/vix/registries.toml`:

```toml
format = 1
[[trusted-key]]
authority-id = "vix-authority"
key-id = "<matching production key-id>"
algorithm = "ed25519"
public-key = "<64 lowercase hex characters from signing.pub>"
```

The CLI supplies the official `https://api.registry.vixcpp.com` route automatically. Private Registry routing and trust configurations remain supported. Before public launch, publish a Vix distribution containing the real reviewed trust anchor or complete a documented trust bootstrap; never disable verification.

## 5. Backups, upgrades and recovery

The signed metadata head is committed last. SQLite catalog rows are reconciled from signed releases on restart, but filesystem and SQLite do not share an atomic transaction. For a consistent cold backup, stop the service, run `deploy/backup.py DATA_ROOT SIGNING_KEY NEW_BACKUP_DIRECTORY`, verify the backup, then restart the service. The backup includes the signing key and must be encrypted and access-controlled off-host. `deploy/restore.py BACKUP NEW_DATA_ROOT NEW_SIGNING_KEY` verifies hashes and refuses existing destinations. Keep this cold procedure as a fallback.

`deploy/online_backup.py` creates an online checkpoint with SQLite's backup API. It reads the signed head, snapshots SQLite, and retries if the head changed. It stages the current signed snapshot, its referenced package objects, and all finalized historical signed snapshots and recovery trust manifests up to that head. Immutable package objects are hard-linked into the private staging directory on the same filesystem, so an ordinary checkpoint does not duplicate their bytes locally. If staging is on a different filesystem, copying is allowed only after a free-space check; a shortage fails the checkpoint clearly. It then validates the staged current state with `registry_server --verify-state`, which uses the backend's exact signed observation and package contract checks. Historical metadata bytes are retained and hash-checked; only the current snapshot receives full semantic verification. The signed head remains the version authority; SQLite catalog reconciliation runs on restart. A publication committed after the checkpoint's head read belongs to a later generation. Short-lived account and audit changes are represented by the SQLite snapshot, while the signed package state is represented by the captured head. Ordinary reads continue during staging and remote transfer. Repeated head changes cause a clear failure; there is no zero-downtime or zero-loss promise.

Each generation has a manifest, verified SHA-256 pool objects, and a completion marker written last. Unchanged objects are reused by digest. `prune` verifies retained objects before deleting older generations and only deletes unreferenced pool objects after rereading the retained manifests. Incomplete or malformed generations block pruning. A later checkpoint can still complete and reuse objects after an interrupted transfer. Once another complete generation and its pool objects are verified, `online_backup.py discard-incomplete --staging-root /var/lib/vix-registry/backup-staging --remote encrypted:production --generation GENERATION` removes only the named partial generation. It refuses a generation with a completion marker and never removes pool objects. Investigate why the transfer stopped before discarding its evidence, then rerun `status` and `prune`. The remote must be an `rclone crypt` remote; its authenticated encryption wraps the private R2 bucket. The local package database and objects remain primary even if R2 is unavailable. An external account integration test is still required before claiming Cloudflare R2 interoperability.

Fill copies of `deploy/rclone-r2.conf.example` and `deploy/backup-environment.example` outside Git, then install them so the `vix-registry` backup service can read its rclone configuration:

```sh
sudo install -m 0600 -o vix-registry -g vix-registry rclone.conf /etc/vix-registry/rclone.conf
sudo install -m 0600 -o vix-registry -g vix-registry backup-environment /etc/vix-registry/backup-environment
```

The rclone configuration contains the account endpoint, private bucket, access key and obscured crypt passphrases. The environment file exposes operator-configurable connection timeout, I/O timeout and retry settings; the backup service also has a 45-minute execution limit. Generate the crypt password and second salt with a trusted `rclone obscure` command and retain their original values offline, separately from the VPS and separately from the signing key and recovery private key. `rclone obscure` only hides the clear text in configuration; the encryption key must have independent offline custody. The recovery private key must stay outside the routine VPS backup. Place only the recovery public key and signed trust manifest on the VPS. Limit the R2 credential to the intended private bucket and prefix.

Install `vix-registry-backup.service` and `.timer` for hourly encrypted checkpoints and `vix-registry-backup-prune.service` and `.timer` for daily 7/4/12 daily, weekly and monthly retention. The services share a local lock. Verify their syntax with `systemd-analyze verify` before enabling. Inspect `journalctl -u vix-registry-backup` and run `online_backup.py status --remote encrypted:production --max-age-hours 26` to alert on stale generations. Check free bytes and inodes in `/var/lib/vix-registry`, SQLite errors, `/ready`, service restarts, Nginx status and TLS certificate expiry. Keep a bounded journald and Nginx log policy. The intended hourly schedule makes an acknowledged publication vulnerable to loss until its first verified remote checkpoint; R2 outages and retries can extend that window. Use a one-hour recovery-point objective plus transfer delay as an operational target, measured from the last complete generation, and a four-hour recovery-time objective as an exercise target. Neither target is a proven guarantee.
Stage the scripts in the versioned release and install the systemd units only after the remote credentials and independent recovery public key are prepared:

```sh
sudo install -m 0644 deploy/vix-registry-backup.service deploy/vix-registry-backup-prune.service /etc/systemd/system/
sudo install -m 0644 deploy/vix-registry-backup.timer deploy/vix-registry-backup-prune.timer /etc/systemd/system/
sudo systemd-analyze verify /etc/systemd/system/vix-registry-backup*.service /etc/systemd/system/vix-registry-backup*.timer
sudo systemctl daemon-reload
sudo systemctl start vix-registry-backup.service
sudo systemctl enable --now vix-registry-backup.timer vix-registry-backup-prune.timer
```

`registry_status.py --api-url https://api.registry.vixcpp.com --data-root /var/lib/vix-registry --certificate /etc/letsencrypt/live/api.registry.vixcpp.com/fullchain.pem --backup-remote encrypted:production` emits JSON with health, readiness, latency, disk bytes and inodes, public certificate lifetime and backup age. Run it with the private `RCLONE_CONFIG` environment and alert on a nonzero exit. Aggregate the privacy-limited Nginx access log by fixed route category for request rate, status distribution and latency; alert on 5xx growth and repeated publication, acquisition or authentication failures. Inspect `systemctl show vix-registry.service` for restart count, memory use and CPU time, and `ss -tn state established` for active connections. The single-process short-code throttle and per-address Nginx limiter do not replace an external abuse response process.

Restore only into an empty isolated data directory and absent signing-key path. Record the greatest signed sequence previously observed by clients from an independent source, then run `online_backup.py restore --generation GENERATION --minimum-sequence SEQUENCE --data-root NEW_DATA_ROOT --signing-key NEW_SIGNING_KEY --remote encrypted:production --recovery-public-key /path/to/recovery.pub --validator /opt/vix-registry/current/registry_server --registry-config /etc/vix-registry/registry.toml`. The command verifies the completion marker, every object digest, the signed metadata, exact package semantics, and SQLite integrity before installing restored paths. Reassign service ownership and check the key is mode `0600`; configure the restored service in isolation, then verify `/ready`, package resolution, acquisition, publisher and administrator state, and a new publication. Never point qualification at an existing production directory. If the restored sequence is older than clients' last observed signed sequence, stop public service and recover a newer complete generation or follow the independent recovery authority procedure; do not invent a newer head or ask clients to ignore rollback detection. Run a populated isolated restoration exercise monthly and record elapsed time and latest complete sequence.

For upgrades, stage a new versioned executable and `.vix-runtime`, retain the old version, stop the service, back up, switch `/opt/vix-registry/current` atomically to the new release, start, and verify `/ready`, signed metadata and a complete download. Roll back by stopping the service, switching the symlink to the previous release and restarting. If a schema migration ran, preserve the backup and restore it into an empty data root before using an older binary that cannot read the new schema. Do not replace immutable package content or signed metadata manually.

Use journald for service logs with a bounded retention policy set on the VPS. Keep secrets out of logs. Monitor `/ready`, disk free space, SQLite errors, backup completion and TLS certificate expiry. The sample unit uses `ProtectSystem=strict` with `ReadWritePaths=/var/lib/vix-registry`; [systemd's execution settings](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html) document this filesystem restriction.

## 6. Live verification gate

After DNS, credentials and TLS are real, verify GitHub sign in and logout, CSRF rejection, publisher creation and membership, browser-assisted `vix publish`, CI token publication, signed `vix add`, exact/compatible updates, a full artifact download count, cache reuse exclusion, frontend pages, suspension and restoration, backup/restore and rollback. The local fixture results do not substitute for this live gate.
