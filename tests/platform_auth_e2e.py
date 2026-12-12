#!/usr/bin/env python3
"""Exercise OAuth state, fixture identity, session, CSRF, logout and replay."""
import http.server
import json
import os
from pathlib import Path
import signal
import queue
import sqlite3
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


ROOT = Path(__file__).resolve().parents[1]


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class OAuthFixture(http.server.BaseHTTPRequestHandler):
    calls = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.calls.append((self.path, body))
        fields = urllib.parse.parse_qs(body.decode())
        if self.path != "/token" or fields.get("code") not in (["fixture-code"], ["fixture-code-2"]) or \
           fields.get("client_secret") != ["fixture-secret"]:
            self.send_response(400)
            self.end_headers()
            return
        token = "fixture-github-token-2" if fields["code"] == ["fixture-code-2"] else "fixture-github-token"
        payload = json.dumps({"access_token": token, "token_type": "bearer"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self.calls.append((self.path, b""))
        token = self.headers.get("Authorization")
        if self.path.startswith("/users/"):
            if self.path == "/users/rate-limit":
                self.send_response(429)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            profiles = {
                "/users/example": {"id": 424242, "login": "example", "avatar_url": ""},
                "/users/renamed": {"id": 424242, "login": "renamed", "avatar_url": ""},
                "/users/member": {"id": 424243, "login": "member", "avatar_url": ""},
            }
            profile = profiles.get(self.path)
            if profile is None:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            payload = json.dumps(profile).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if self.path != "/user" or token not in ("Bearer fixture-github-token",
                                                   "Bearer fixture-github-token-2"):
            self.send_response(401)
            self.end_headers()
            return
        payload = (b'{"id":424243,"login":"member-renamed","name":"Member User","avatar_url":""}'
                   if token.endswith("-2") else
                   b'{"id":424242,"login":"example","name":"Example User","avatar_url":""}')
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_):
        pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


def request(opener, url, headers=None, method="GET", payload=None):
    try:
        with opener.open(urllib.request.Request(url, headers=headers or {},
                                                method=method,
                                                data=payload if payload is not None else
                                                (b"" if method in ("POST", "PUT") else None)),
                         timeout=8) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.headers, error.read()


def run(exe, temp):
    temp = Path(temp)
    private, public = temp / "sign.key", temp / "sign.pub"
    subprocess.run([str(exe), "--generate-key", str(private), str(public)], check=True)
    cert, tls_key = temp / "server.pem", temp / "server.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", str(tls_key), "-out", str(cert)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    tls_key.chmod(0o600)
    oauth_port, api_port = free_port(), free_port()
    oauth = http.server.ThreadingHTTPServer(("127.0.0.1", oauth_port), OAuthFixture)
    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_tls.load_cert_chain(str(cert), str(tls_key))
    oauth.socket = server_tls.wrap_socket(oauth.socket, server_side=True)
    thread = threading.Thread(target=oauth.serve_forever, daemon=True)
    thread.start()
    origin = f"https://localhost:{api_port}"
    config = temp / "registry.toml"
    config.write_text(f'format = 1\nregistry-id = "vix"\nauthority-id = "vix-authority"\n'
                      f'key-id = "local-key"\nport = {api_port}\ndata-root = "{temp / "data"}"\n'
                      f'signing-key-file = "{private}"\ntls-certificate-file = "{cert}"\n'
                      f'tls-private-key-file = "{tls_key}"\n'
                      f'[web]\npublic-origin = "{origin}"\napi-origin = "{origin}"\n'
                      'development = true\nadministrator-github-username = "example"\n'
                      'github-client-id-env = "TEST_GITHUB_ID"\n'
                      'github-client-secret-env = "TEST_GITHUB_SECRET"\n'
                      f'github-authorize-url = "https://localhost:{oauth_port}/authorize"\n'
                      'github-token-host = "localhost"\n'
                      f'github-token-port = {oauth_port}\ngithub-token-path = "/token"\n'
                      'github-user-host = "localhost"\n'
                      f'github-user-port = {oauth_port}\ngithub-user-path = "/user"\n'
                      f'github-ca-file = "{cert}"\n')
    env = dict(os.environ, TEST_GITHUB_ID="fixture-client", TEST_GITHUB_SECRET="fixture-secret")
    server = subprocess.Popen([str(exe), str(config)], env=env, cwd=temp,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    context = ssl.create_default_context(cafile=str(cert))
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), NoRedirect())
    try:
        for _ in range(100):
            if server.poll() is not None:
                raise AssertionError(f"Registry exited: {server.stderr.read()}")
            try:
                if request(opener, origin + "/health")[0] == 200:
                    break
            except (OSError, ssl.SSLError):
                pass
            time.sleep(0.05)
        else:
            raise AssertionError("Registry did not become ready")
        assert ("/users/example", b"") in OAuthFixture.calls
        OAuthFixture.calls.clear()
        status, headers, _ = request(opener, origin + "/auth/github/start")
        assert status == 302, status
        oauth_cookie = headers["Set-Cookie"].split(";", 1)[0]
        location = headers["Location"]
        state = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)["state"][0]
        assert len(state) == 64 and "client_secret" not in location
        bad = request(opener, origin + f"/auth/github/callback?state={state}&code=fixture-code",
                      {"Cookie": "vix_registry_oauth=wrong"})
        assert bad[0] == 400 and not OAuthFixture.calls
        callback = request(opener, origin + f"/auth/github/callback?state={state}&code=fixture-code",
                           {"Cookie": oauth_cookie})
        assert callback[0] == 302, callback
        assert len(OAuthFixture.calls) == 2
        session_cookie = callback[1]["Set-Cookie"].split(";", 1)[0]
        assert callback[1]["Location"] == origin + "/dashboard"
        me = request(opener, origin + "/api/v1/me", {"Cookie": session_cookie})
        assert me[0] == 200, me
        profile = json.loads(me[2])
        assert profile["github_id"] == 424242 and profile["administrator"]
        assert profile["login"] == "example" and len(profile["csrf_token"]) == 64
        headers = {"Cookie": session_cookie, "Origin": origin,
                   "X-CSRF-Token": profile["csrf_token"], "Content-Type": "application/json"}
        created = request(opener, origin + "/api/v1/publishers", headers, "POST",
                          json.dumps({"name": "example", "kind": "personal"}).encode())
        assert created[0] == 201, created
        assert json.loads(created[2])["role"] == "owner"
        login_start = request(opener, origin + "/auth/github/start?authorization_code=ABCD-123456")
        assert login_start[0] == 302
        login_cookie = login_start[1]["Set-Cookie"].split(";", 1)[0]
        login_state = urllib.parse.parse_qs(
            urllib.parse.urlparse(login_start[1]["Location"]).query)["state"][0]
        login_callback = request(opener, origin +
            f"/auth/github/callback?state={login_state}&code=fixture-code", {"Cookie": login_cookie})
        assert login_callback[0] == 302
        assert login_callback[1]["Location"] == origin + "/authorize?code=ABCD-123456"
        sessions = request(opener, origin + "/api/v1/sessions", headers)
        assert sessions[0] == 200 and len(json.loads(sessions[2])["sessions"]) == 2
        preflight = request(opener, origin + "/api/v1/tokens",
            {"Origin": origin, "Access-Control-Request-Method": "POST"}, "OPTIONS")
        assert preflight[0] == 204 and preflight[1]["Access-Control-Allow-Origin"] == origin
        assert request(opener, origin + "/api/v1/tokens",
            {"Origin": "https://untrusted.example", "Access-Control-Request-Method": "POST"}, "OPTIONS")[0] == 403
        assert request(opener, origin + "/api/v1/publishers", headers)[0] == 200
        cli = os.environ.get("VIX_CLI_UNDER_TEST")
        if cli:
            package_root = temp / "interactive-package"
            (package_root / "include").mkdir(parents=True)
            (package_root / "src").mkdir()
            (package_root / "vix.package.toml").write_text(
                'format = 1\n[package]\nsource = "registry"\nregistry = "vix"\n'
                'publisher = "example"\nname = "sample"\nversion = "1.0.0"\n'
                '[integration]\ntype = "native-vix"\ninclude-roots = ["include"]\n'
                '[[exports]]\nname = "core"\nproject-target = "sample_core"\n')
            (package_root / "vix.toml").write_text(
                'format = 1\n[project]\nname = "sample"\n[[targets]]\n'
                'name = "sample_core"\nkind = "static"\nsources = ["src/sample.cpp"]\n'
                '[targets.includes]\npublic = ["include"]\n')
            (package_root / "include/sample.hpp").write_text('#pragma once\nint sample();\n')
            (package_root / "src/sample.cpp").write_text('#include "sample.hpp"\nint sample() { return 1; }\n')
            publish_config = temp / "publishing.toml"
            publish_config.write_text(f'format = 1\n[registries.vix]\nendpoint = "{origin}"\n')
            cli_env = dict(env, VIX_PUBLISH_CONFIG=str(publish_config), SSL_CERT_FILE=str(cert))
            cli_env["XDG_STATE_HOME"] = str(temp / "cli-state")
            cli_env["XDG_CACHE_HOME"] = str(temp / "cli-cache")
            registry_config = temp / "registries.toml"
            registry_config.write_text(f'format = 1\n[[registry]]\nid = "vix"\n'
                f'authority-id = "vix-authority"\nlocations = ["{origin}"]\n'
                f'[[trusted-key]]\nauthority-id = "vix-authority"\nkey-id = "local-key"\n'
                f'algorithm = "ed25519"\npublic-key = "{public.read_bytes().hex()}"\n')
            cli_env["VIX_REGISTRY_CONFIG"] = str(registry_config)
            def cli_run(*args, cwd, succeeds=True):
                result = subprocess.run([cli, *args], cwd=cwd, env=cli_env,
                    capture_output=True, text=True, timeout=20)
                assert (result.returncode == 0) == succeeds, (args, result.stdout, result.stderr)
                return result
            cli_env.pop("CI", None)
            cli_process = subprocess.Popen([cli, "publish"], cwd=package_root, env=cli_env,
                                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                           text=True, bufsize=1)
            output = []
            codes = queue.Queue()
            def read_cli():
                for line in cli_process.stdout:
                    output.append(line)
                    if line.startswith("Code: "):
                        codes.put(line.removeprefix("Code: ").strip())
            reader = threading.Thread(target=read_cli, daemon=True)
            reader.start()
            code_line = codes.get(timeout=15)
            decision = request(opener, origin + f"/api/v1/authorizations/{code_line}/approve",
                               headers, "POST")
            assert decision[0] == 200, decision
            assert cli_process.wait(timeout=15) == 0, cli_process.stderr.read()
            reader.join(timeout=2)
            assert "Published example/sample@1.0.0" in "".join(output), (output, cli_process.stderr.read())
            assert "Content sha256:" not in "".join(output)
            assert origin + "/example/sample" in "".join(output)
            assert request(opener, origin + "/api/v1/catalog/example/sample")[0] == 200
            consumer = temp / "lifecycle-consumer"
            consumer.mkdir()
            consumer_manifest = ('format = 1\n[project]\nname = "lifecycle-consumer"\n'
                '[[targets]]\nname = "app"\nkind = "executable"\nsources = ["main.cpp"]\n')
            (consumer / "vix.toml").write_text(consumer_manifest)
            (consumer / "main.cpp").write_text('int main() { return 0; }\n')
            cli_run("add", "example/sample", "--registry", "vix", "--version", "exact=1.0.0", cwd=consumer)
            cli_run("install", cwd=consumer)
            cli_run("install", "--offline", cwd=consumer)
            trusted_ca = cli_env.pop("SSL_CERT_FILE")
            untrusted_install = cli_run("install", cwd=consumer, succeeds=False)
            assert "certificate" in untrusted_install.stderr.lower(), untrusted_install.stderr
            cli_env["SSL_CERT_FILE"] = trusted_ca
            original_registry_config = cli_env["VIX_REGISTRY_CONFIG"]
            unavailable_config = temp / "registry-unavailable.toml"
            unavailable_config.write_text(registry_config.read_text().replace(origin,
                "https://localhost:65534"))
            cli_env["VIX_REGISTRY_CONFIG"] = str(unavailable_config)
            unavailable_install = cli_run("install", cwd=consumer, succeeds=False)
            assert "connection refused" in unavailable_install.stderr.lower(), unavailable_install.stderr
            cli_run("install", "--offline", cwd=consumer)
            cli_env["VIX_REGISTRY_CONFIG"] = original_registry_config
            lifecycle_url = origin + "/api/v1/packages/example/sample/versions/1.0.0/lifecycle"
            assert request(opener, lifecycle_url, {"Content-Type": "application/json"}, "PUT",
                b'{"state":"yanked","reason":"fixture withdrawal"}')[0] == 403
            changed = request(opener, lifecycle_url, headers, "PUT",
                b'{"state":"deprecated","reason":"use a newer release"}')
            assert changed[0] == 200, changed
            version_record = json.loads(request(opener,
                origin + "/api/v1/catalog/example/sample/versions/1.0.0")[2])
            assert version_record["state"] == "deprecated" and version_record["reason"] == "use a newer release"
            deprecated = cli_run("update", cwd=consumer)
            assert "warning: example/sample@1.0.0 is deprecated" in deprecated.stdout, \
                (deprecated.stdout, deprecated.stderr)
            assert "= note: use a newer release" in deprecated.stdout, \
                (deprecated.stdout, deprecated.stderr)
            assert request(opener, lifecycle_url, headers, "PUT",
                b'{"state":"yanked","reason":"withdrawn for testing"}')[0] == 200
            yanked = cli_run("update", cwd=consumer)
            assert "warning: example/sample@1.0.0 is yanked" in yanked.stdout, \
                (yanked.stdout, yanked.stderr)
            compatible = temp / "lifecycle-compatible"
            compatible.mkdir()
            (compatible / "vix.toml").write_text(consumer_manifest)
            (compatible / "main.cpp").write_text('int main() { return 0; }\n')
            cli_run("add", "example/sample", "--registry", "vix",
                "--version", "compatible=1.0.0", cwd=compatible, succeeds=False)
            assert request(opener, lifecycle_url, headers, "PUT",
                b'{"state":"revoked","reason":"verified compromise"}')[0] == 200
            revoked_exact = cli_run("add", "example/sample", "--registry", "vix",
                "--version", "exact=1.0.0", cwd=compatible, succeeds=False)
            assert "package version has been revoked" in revoked_exact.stderr
            assert "verified compromise" in revoked_exact.stderr
            refreshed = cli_run("install", cwd=consumer, succeeds=False)
            assert "package version has been revoked" in refreshed.stderr
            assert "verified compromise" in refreshed.stderr
            cli_run("update", cwd=consumer, succeeds=False)
            offline = cli_run("install", "--offline", cwd=consumer, succeeds=False)
            assert "revoked" in offline.stderr.lower()
            assert request(opener, lifecycle_url, headers, "PUT",
                b'{"state":"published","reason":"restore"}')[0] == 409
            hidden = request(opener, origin + "/api/v1/admin/packages/example/sample/visibility",
                             headers, "PUT", b'{"hidden":true,"reason":"fixture moderation"}')
            assert hidden[0] == 200 and request(
                opener, origin + "/api/v1/catalog/example/sample")[0] == 404
            assert request(opener, origin + "/metadata/v1/registries/vix/head.toml")[0] == 200
            restored = request(opener, origin + "/api/v1/admin/packages/example/sample/visibility",
                               headers, "PUT", b'{"hidden":false,"reason":""}')
            assert restored[0] == 200 and request(
                opener, origin + "/api/v1/catalog/example/sample")[0] == 200
        issued = request(opener, origin + "/api/v1/tokens", headers, "POST",
                         json.dumps({"name": "CI", "publisher": "example",
                                     "package": "sample", "expires_in_days": 7}).encode())
        assert issued[0] == 201, issued
        token = json.loads(issued[2])
        assert token["token"].startswith("vixr_")
        listed = request(opener, origin + "/api/v1/tokens", headers)
        assert listed[0] == 200 and token["token"].encode() not in listed[2]
        if cli:
            package_manifest = package_root / "vix.package.toml"
            package_manifest.write_text(package_manifest.read_text().replace(
                'version = "1.0.0"', 'version = "1.0.1"'))
            ci_environment = dict(cli_env, VIX_REGISTRY_TOKEN=token["token"], CI="true")
            ci_publish = subprocess.run([cli, "publish", "--verbose"], cwd=package_root,
                env=ci_environment, capture_output=True, text=True, timeout=20)
            assert ci_publish.returncode == 0 and "Published example/sample@1.0.1" in ci_publish.stdout, ci_publish.stderr
            assert "Content sha256:" in ci_publish.stdout
            assert token["token"] not in ci_publish.stdout + ci_publish.stderr
        prepared = request(opener, origin + "/api/v1/authorizations",
                           {"Content-Type": "application/json"}, "POST",
                           json.dumps({"registry": "vix", "publisher": "example",
                                       "package": "sample", "version": "1.0.0",
                                       "content_id": "sha256:" + "0" * 64}).encode())
        assert prepared[0] == 201, prepared
        authorization = json.loads(prepared[2])
        code = authorization["code"]
        details = request(opener, origin + f"/api/v1/authorizations/{code}", headers)
        assert details[0] == 200 and json.loads(details[2])["package"] == "sample"
        approved = request(opener, origin + f"/api/v1/authorizations/{code}/approve",
                           headers, "POST")
        assert approved[0] == 200, approved
        poll = request(opener, origin + "/api/v1/authorizations/poll",
                       {"Content-Type": "application/json"}, "POST",
                       json.dumps({"poll_token": authorization["poll_token"]}).encode())
        assert poll[0] == 200 and json.loads(poll[2])["publication_token"].startswith("vixp_")
        assert request(opener, origin + f"/api/v1/authorizations/{code}/approve",
                       headers, "POST")[0] == 409
        denied_request = request(opener, origin + "/api/v1/authorizations",
            {"Content-Type": "application/json"}, "POST",
            json.dumps({"registry": "vix", "publisher": "example", "package": "sample",
                        "version": "1.0.1", "content_id": "sha256:" + "1" * 64}).encode())
        assert denied_request[0] == 201
        denied_auth = json.loads(denied_request[2])
        assert request(opener, origin + "/api/v1/authorizations/" + denied_auth["code"] +
                       "/deny", headers, "POST")[0] == 200
        denied_poll = request(opener, origin + "/api/v1/authorizations/poll",
            {"Content-Type": "application/json"}, "POST",
            json.dumps({"poll_token": denied_auth["poll_token"]}).encode())
        assert denied_poll[0] == 200 and json.loads(denied_poll[2]) == {"status": "denied"}
        assert request(opener, origin + "/api/v1/authorizations/" + denied_auth["code"] +
                       "/approve", headers, "POST")[0] == 409
        expired_request = request(opener, origin + "/api/v1/authorizations",
            {"Content-Type": "application/json"}, "POST",
            json.dumps({"registry": "vix", "publisher": "example", "package": "sample",
                        "version": "1.0.2", "content_id": "sha256:" + "2" * 64}).encode())
        assert expired_request[0] == 201
        expired_auth = json.loads(expired_request[2])
        with sqlite3.connect(temp / "data/platform.sqlite") as database:
            database.execute("UPDATE authorizations SET expires_at=1 WHERE version='1.0.2'")
        expired_poll = request(opener, origin + "/api/v1/authorizations/poll",
            {"Content-Type": "application/json"}, "POST",
            json.dumps({"poll_token": expired_auth["poll_token"]}).encode())
        assert expired_poll[0] == 410
        assert request(opener, origin + "/api/v1/authorizations/" + expired_auth["code"],
                       headers)[0] == 404
        revoked = request(opener, origin + "/api/v1/tokens/" + token["id"], headers, "DELETE")
        assert revoked[0] == 204
        assert json.loads(request(opener, origin + "/api/v1/tokens", headers)[2])["tokens"][0]["revoked"]
        if cli:
            package_manifest.write_text(package_manifest.read_text().replace(
                'version = "1.0.1"', 'version = "1.0.2"'))
            revoked_publish = subprocess.run([cli, "publish"], cwd=package_root,
                env=ci_environment, capture_output=True, text=True, timeout=20)
            assert revoked_publish.returncode != 0 and token["token"] not in (
                revoked_publish.stdout + revoked_publish.stderr)
            expiring = request(opener, origin + "/api/v1/tokens", headers, "POST",
                json.dumps({"name": "expiring", "publisher": "example",
                            "package": "sample", "expires_in_days": 1}).encode())
            assert expiring[0] == 201
            expiring_token = json.loads(expiring[2])
            with sqlite3.connect(temp / "data/platform.sqlite") as database:
                database.execute("UPDATE access_tokens SET expires_at=1 WHERE id=?",
                                 (expiring_token["id"],))
            expired_environment = dict(cli_env, VIX_REGISTRY_TOKEN=expiring_token["token"], CI="true")
            expired_publish = subprocess.run([cli, "publish"], cwd=package_root,
                env=expired_environment, capture_output=True, text=True, timeout=20)
            assert expired_publish.returncode != 0 and expiring_token["token"] not in (
                expired_publish.stdout + expired_publish.stderr)
        calls_before_replay = len(OAuthFixture.calls)
        replay = request(opener, origin + f"/auth/github/callback?state={state}&code=fixture-code",
                         {"Cookie": oauth_cookie})
        assert replay[0] == 400 and len(OAuthFixture.calls) == calls_before_replay
        organization = request(opener, origin + "/api/v1/publishers", headers, "POST",
                               json.dumps({"name": "acme", "kind": "organization"}).encode())
        assert organization[0] == 201, organization
        invited = request(opener, origin + "/api/v1/publishers/acme/invitations", headers, "POST",
                          json.dumps({"github_username": "member", "role": "maintainer"}).encode())
        assert invited[0] == 201, invited
        assert json.loads(invited[2])["github_username"] == "member"
        assert request(opener, origin + "/api/v1/publishers/acme/invitations", headers, "POST",
            json.dumps({"github_username": "member", "role": "member"}).encode())[0] == 409
        missing_invitation = request(opener, origin + "/api/v1/publishers/acme/invitations", headers, "POST",
            json.dumps({"github_username": "missing", "role": "member"}).encode())
        assert missing_invitation[0] == 404, missing_invitation
        limited_invitation = request(opener, origin + "/api/v1/publishers/acme/invitations", headers, "POST",
            json.dumps({"github_username": "rate-limit", "role": "member"}).encode())
        assert limited_invitation[0] == 503, limited_invitation
        invitation_id = json.loads(invited[2])["id"]
        second_start = request(opener, origin + "/auth/github/start")
        assert second_start[0] == 302
        second_cookie = second_start[1]["Set-Cookie"].split(";", 1)[0]
        second_state = urllib.parse.parse_qs(
            urllib.parse.urlparse(second_start[1]["Location"]).query)["state"][0]
        second_callback = request(opener, origin +
            f"/auth/github/callback?state={second_state}&code=fixture-code-2",
            {"Cookie": second_cookie})
        assert second_callback[0] == 302, second_callback
        member_cookie = second_callback[1]["Set-Cookie"].split(";", 1)[0]
        member_profile = json.loads(request(opener, origin + "/api/v1/me",
                                            {"Cookie": member_cookie})[2])
        assert member_profile["github_id"] == 424243 and not member_profile["administrator"]
        assert member_profile["login"] == "member-renamed"
        member_headers = {"Cookie": member_cookie, "Origin": origin,
                          "X-CSRF-Token": member_profile["csrf_token"],
                          "Content-Type": "application/json"}
        assert request(opener, origin + "/api/v1/tokens", member_headers, "POST",
                       json.dumps({"name": "before", "publisher": "acme"}).encode())[0] == 403
        accepted = request(opener, origin + f"/api/v1/invitations/{invitation_id}/accept",
                           member_headers, "POST")
        assert accepted[0] == 200 and json.loads(accepted[2])["role"] == "maintainer"
        member_token = request(opener, origin + "/api/v1/tokens", member_headers, "POST",
                               json.dumps({"name": "after", "publisher": "acme"}).encode())
        assert member_token[0] == 201, member_token
        promote = request(opener, origin +
            f"/api/v1/publishers/acme/members/{member_profile['id']}", headers, "PUT",
            json.dumps({"role": "owner"}).encode())
        assert promote[0] == 200, promote
        demote = request(opener, origin +
            f"/api/v1/publishers/acme/members/{profile['id']}", headers, "PUT",
            json.dumps({"role": "member"}).encode())
        assert demote[0] == 200, demote
        last_owner = request(opener, origin +
            f"/api/v1/publishers/acme/members/{member_profile['id']}", member_headers, "PUT",
            json.dumps({"role": "member"}).encode())
        assert last_owner[0] == 409, last_owner
        assert request(opener, origin +
            f"/api/v1/publishers/acme/members/{member_profile['id']}", headers, "PUT",
            json.dumps({"role": "member"}).encode())[0] == 403
        admin_list = request(opener, origin + "/api/v1/admin/accounts", headers)
        assert admin_list[0] == 200 and len(json.loads(admin_list[2])["accounts"]) == 2
        assert request(opener, origin + "/api/v1/admin/accounts", member_headers)[0] == 403
        suspend = request(opener, origin + "/api/v1/admin/accounts/" + str(member_profile["id"]) +
                          "/suspension", headers, "PUT", b'{"suspended":true}')
        assert suspend[0] == 200, suspend
        assert request(opener, origin + "/api/v1/me", {"Cookie": member_cookie})[0] == 401
        restore = request(opener, origin + "/api/v1/admin/accounts/" + str(member_profile["id"]) +
                          "/suspension", headers, "PUT", b'{"suspended":false}')
        assert restore[0] == 200, restore
        publisher_suspend = request(opener, origin + "/api/v1/admin/publishers/acme/suspension",
                                    headers, "PUT", b'{"suspended":true}')
        assert publisher_suspend[0] == 200 and request(
            opener, origin + "/api/v1/publishers/acme")[0] == 404
        assert request(opener, origin + "/api/v1/admin/audit", headers)[0] == 200
        denied = request(opener, origin + "/api/v1/logout",
                         {"Cookie": session_cookie, "Origin": origin}, "POST")
        assert denied[0] == 403
        logout = request(opener, origin + "/api/v1/logout",
                         {"Cookie": session_cookie, "Origin": origin,
                          "X-CSRF-Token": profile["csrf_token"]}, "POST")
        assert logout[0] == 204, logout
        assert request(opener, origin + "/api/v1/me", {"Cookie": session_cookie})[0] == 401
        print("OAuth fixture, sessions, publishers, roles, tokens, grants and replay passed")
    finally:
        server.send_signal(signal.SIGTERM)
        try:
            _, stderr = server.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
            _, stderr = server.communicate()
        assert "fixture-secret" not in stderr and "fixture-github-token" not in stderr
        original_config = config.read_text()
        config.write_text(original_config.replace('administrator-github-username = "example"',
                                                  'administrator-github-username = "member"'))
        conflict = subprocess.run([str(exe), str(config)], env=env, cwd=temp,
                                  capture_output=True, text=True, timeout=15)
        assert conflict.returncode != 0 and "persisted GitHub identity" in conflict.stderr
        restart_port = free_port()
        restart_origin = f"https://localhost:{restart_port}"
        config.write_text(original_config.replace('administrator-github-username = "example"',
                                                  'administrator-github-username = "renamed"')
                                  .replace(f"port = {api_port}", f"port = {restart_port}")
                                  .replace(origin, restart_origin))
        renamed = subprocess.Popen([str(exe), str(config)], env=env, cwd=temp,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        try:
            for _ in range(100):
                if renamed.poll() is not None:
                    raise AssertionError(f"renamed administrator restart failed: {renamed.stderr.read()}")
                try:
                    if request(opener, restart_origin + "/health")[0] == 200:
                        break
                except (OSError, ssl.SSLError):
                    pass
                time.sleep(0.05)
            else:
                raise AssertionError("renamed administrator restart did not become ready")
        finally:
            renamed.send_signal(signal.SIGTERM)
            renamed.communicate(timeout=10)
        persisted = sqlite3.connect(temp / "data/platform.sqlite").execute(
            "SELECT github_id,login FROM administrator_identity WHERE singleton=1").fetchone()
        assert persisted == (424242, "renamed"), persisted
        oauth.shutdown()
        thread.join(timeout=5)


if __name__ == "__main__":
    candidates = sorted((ROOT / ".vix/build").glob("*/backend/registry_server"),
                        key=lambda value: value.stat().st_mtime, reverse=True)
    if not candidates:
        raise SystemExit("build registry_server before running this test")
    with tempfile.TemporaryDirectory(prefix="vix-registry-platform-auth-") as path:
        run(candidates[0], path)
