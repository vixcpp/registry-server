# Single-VPS deployment preparation

These files prepare the service; they do not deploy it. The currently local Rix Git revision in `vix.lock` must be published to the canonical Git remote before a clean VPS build can resolve it. The production Ed25519 signing key, GitHub OAuth credentials, VPS, DNS records and Vercel project do not yet exist.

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

Create an A and, if applicable, AAAA record for `api.registry.vixcpp.com` pointing to the VPS. Allow inbound 22 (restricted operational access), 80 and 443; reject inbound 8443. Configure Nginx with the public certificate, verify `nginx -t`, then enable the service and Nginx. Check:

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
sudo install -m 0644 deploy/nginx-api.conf /etc/nginx/sites-available/vix-registry-api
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

The signed metadata head is committed last. SQLite catalog rows are reconciled from signed releases on restart, but filesystem and SQLite do not share an atomic transaction. For a consistent cold backup, stop the service, run `deploy/backup.py DATA_ROOT SIGNING_KEY NEW_BACKUP_DIRECTORY`, verify the backup, then restart the service. The backup includes the signing key and must be encrypted and access-controlled off-host. `deploy/restore.py BACKUP NEW_DATA_ROOT NEW_SIGNING_KEY` verifies hashes and refuses existing destinations. Reassign service ownership, inspect the restored key permissions and start the service; `/ready` and a signed package resolution must pass. Test restoration periodically.

For upgrades, stage a new versioned executable and `.vix-runtime`, retain the old version, stop the service, back up, switch `/opt/vix-registry/current` atomically to the new release, start, and verify `/ready`, signed metadata and a complete download. Roll back by stopping the service, switching the symlink to the previous release and restarting. If a schema migration ran, preserve the backup and restore it into an empty data root before using an older binary that cannot read the new schema. Do not replace immutable package content or signed metadata manually.

Use journald for service logs with a bounded retention policy set on the VPS. Keep secrets out of logs. Monitor `/ready`, disk free space, SQLite errors, backup completion and TLS certificate expiry. The sample unit uses `ProtectSystem=strict` with `ReadWritePaths=/var/lib/vix-registry`; [systemd's execution settings](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html) document this filesystem restriction.

## 6. Live verification gate

After DNS, credentials and TLS are real, verify GitHub sign in and logout, CSRF rejection, publisher creation and membership, browser-assisted `vix publish`, CI token publication, signed `vix add`, exact/compatible updates, a full artifact download count, cache reuse exclusion, frontend pages, suspension and restoration, backup/restore and rollback. The local fixture results do not substitute for this live gate.
