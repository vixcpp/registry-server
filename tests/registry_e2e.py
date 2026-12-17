#!/usr/bin/env python3
"""Installed Vix publication, signed resolution, acquisition, build and offline reuse."""

import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import time
import tomllib
import urllib.error
import urllib.request


ROOT = Path(__file__).resolve().parents[1]
MIRROR = os.environ.get("RIX_GIT_MIRROR")
if not MIRROR:
    raise SystemExit("set RIX_GIT_MIRROR to a local Rix Git mirror containing the locked commit")


def run(args, cwd, env, success=True, timeout=90):
    if args and args[0] == "vix" and os.environ.get("VIX_CLI_UNDER_TEST"):
        args = [os.environ["VIX_CLI_UNDER_TEST"], *args[1:]]
    result = subprocess.run(args, cwd=cwd, env=env, text=True, capture_output=True, timeout=timeout)
    if success != (result.returncode == 0):
        raise AssertionError(f"{args} returned {result.returncode}\n{result.stdout}\n{result.stderr}")
    return result


def request(url, cert, method="GET", data=None, headers=None):
    context = ssl.create_default_context(cafile=str(cert))
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data, method=method,
                                                            headers=headers or {}), context=context,
                                        timeout=5) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


with tempfile.TemporaryDirectory(prefix="vix-registry-server-") as temporary:
    base = Path(temporary)
    git_config = base / "gitconfig"
    git_config.write_text(f'[url "{Path(MIRROR).resolve().as_uri()}"]\n'
                          '    insteadOf = https://github.com/rixcpp/rix.git\n')
    env = os.environ.copy()
    if os.environ.get("VIX_CLI_UNDER_TEST"):
        env["VIX_SELECTED_SDK_PREFIX"] = str(Path(shutil.which("vix")).resolve().parents[1])
    for variable in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env.pop(variable, None)
    for name in ("HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
        path = base / name.lower()
        path.mkdir()
        env[name] = str(path)
    env["GIT_CONFIG_GLOBAL"] = str(git_config)
    blocked_tools = base / "blocked-tools"
    blocked_tools.mkdir()
    for name in ("cmake", "ninja"):
        command = blocked_tools / name
        command.write_text("#!/bin/sh\necho unexpected-build-tool >&2\nexit 99\n")
        command.chmod(0o755)
    env["PATH"] = str(blocked_tools) + ":" + env["PATH"]
    run(["vix", "build", "registry_server", "-r"], ROOT, env)
    candidates = sorted((ROOT / ".vix/build").glob("*/backend/registry_server"),
                        key=lambda path: path.stat().st_mtime_ns, reverse=True)
    assert candidates, "Registry executable was not built"
    deployment = base / "deployment"
    deployment.mkdir()
    executable = deployment / "registry_server"
    shutil.copy2(candidates[0], executable)
    shutil.copytree(candidates[0].parent / ".vix-runtime", deployment / ".vix-runtime")
    service_env = dict(env, PATH="/usr/bin:/bin")
    private, public = base / "authority.key", base / "authority.pub"
    run([str(executable), "--generate-key", str(private), str(public)], ROOT, service_env)
    assert private.stat().st_mode & 0o077 == 0
    next_private, next_public = base / "next-authority.key", base / "next-authority.pub"
    recovery_private, recovery_public = base / "recovery.key", base / "recovery.pub"
    run([str(executable), "--generate-key", str(next_private), str(next_public)], ROOT, service_env)
    run([str(executable), "--generate-key", str(recovery_private), str(recovery_public)], ROOT, service_env)
    trust_path = base / "trust.toml"
    def write_trust(generation, active, keys, signer=recovery_private):
        unsigned = (f'format = 1\nregistry-id = "vix"\nauthority-id = "vix-authority"\n'
                    f'generation = {generation}\nactive-key-id = "{active}"\n')
        for key_id, key_file in keys:
            unsigned += f'[[keys]]\nid = "{key_id}"\npublic-key = "{key_file.read_bytes().hex()}"\n'
        unsigned_path = base / "unsigned-trust.toml"
        unsigned_path.write_text(unsigned)
        signature = run([str(executable), "--sign-trust", str(unsigned_path), str(signer)],
                        ROOT, service_env).stdout.strip()
        trust_path.write_text(unsigned.replace('[[keys]]', f'signature = "{signature}"\n[[keys]]', 1))
    write_trust(1, "local-key", [("local-key", public), ("next-key", next_public)])
    cert, tls_key = base / "server.pem", base / "server.key"
    run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
         "-keyout", str(tls_key), "-out", str(cert)], ROOT, env)
    tls_key.chmod(0o600)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    frontend = os.environ.get("REGISTRY_FRONTEND")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        web_port = probe.getsockname()[1]
    data_root = base / "data"
    config = base / "registry.toml"
    config.write_text(f'format = 1\nregistry-id = "vix"\nauthority-id = "vix-authority"\n'
                      f'key-id = "local-key"\nport = {port}\n'
                      f'data-root = "{data_root}"\nsigning-key-file = "{private}"\n'
                      f'trust-manifest-file = "{trust_path}"\nrecovery-public-key-file = "{recovery_public}"\n'
                      f'tls-certificate-file = "{cert}"\ntls-private-key-file = "{tls_key}"\n'
                      'maximum-publication-bytes = 8388608\n'
                      + (f'[web]\npublic-origin = "https://localhost:{web_port}"\n'
                         f'api-origin = "https://localhost:{port}"\n' if frontend else '') +
                      '[publisher-token-env]\nacme = "VIX_TEST_TOKEN"\n')
    env["VIX_TEST_TOKEN"] = "publisher-token"
    env["SSL_CERT_FILE"] = str(cert)
    endpoint = f"https://localhost:{port}"
    publishing = base / "publishing.toml"
    publishing.write_text(f'format = 1\n[registries.vix]\nendpoint = "{endpoint}"\n'
                          'token_env = "VIX_TEST_TOKEN"\n')
    env["VIX_PUBLISH_CONFIG"] = str(publishing)
    registries = base / "registries.toml"
    registries.write_text(f'format = 1\n[[registry]]\nid = "vix"\n'
                          f'authority-id = "vix-authority"\nlocations = ["{endpoint}"]\n'
                          f'[[recovery-key]]\nauthority-id = "vix-authority"\n'
                          f'algorithm = "ed25519"\n'
                          f'public-key = "{recovery_public.read_bytes().hex()}"\n')
    env["VIX_REGISTRY_CONFIG"] = str(registries)

    service_env.update({"VIX_TEST_TOKEN": env["VIX_TEST_TOKEN"], "SSL_CERT_FILE": env["SSL_CERT_FILE"]})
    process = subprocess.Popen([str(executable), str(config)], cwd=deployment, env=service_env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        for _ in range(100):
            if process.poll() is not None:
                raise AssertionError(f"Registry exited at startup: {process.stderr.read()}")
            try:
                status, body = request(endpoint + "/health", cert)
                if status == 200 and json.loads(body) == {"status": "ok"}:
                    break
            except (OSError, ssl.SSLError):
                pass
            time.sleep(0.05)
        else:
            raise AssertionError("Registry health endpoint did not become ready")

        publisher = base / "publisher"
        (publisher / "include").mkdir(parents=True)
        (publisher / "src").mkdir()
        (publisher / "vix.package.toml").write_text(
            'format = 1\n[package]\nsource = "registry"\nregistry = "vix"\n'
            'publisher = "acme"\nname = "answer"\nversion = "1.0.0"\n'
            'description = "A tiny library that returns the answer."\n'
            'license = "MIT OR Apache-2.0"\n'
            'repository = "https://github.com/acme/answer"\n'
            'homepage = "https://example.org/answer"\nkeywords = ["answer", "math"]\n'
            '[integration]\ntype = "native-vix"\ninclude-roots = ["include"]\n'
            '[[exports]]\nname = "core"\nproject-target = "answer_core"\n')
        (publisher / "vix.toml").write_text(
            'format = 1\n[project]\nname = "answer"\n[[targets]]\nname = "answer_core"\n'
            'kind = "static"\nsources = ["src/answer.cpp"]\n[targets.includes]\npublic = ["include"]\n')
        (publisher / "include/answer.hpp").write_text("#pragma once\nint answer();\n")
        (publisher / "README.md").write_text("# Answer\n\nA tiny library that returns the answer.\n")
        (publisher / "LICENSE").write_text("Test license text.\n")
        source = publisher / "src/answer.cpp"
        source.write_text('#include "answer.hpp"\nint answer() { return 42; }\n')
        invalid = json.dumps({"protocol": "vix-package-publication-v1", "registry": "vix",
                              "publisher": "acme", "package": "answer", "version": "1.0.0",
                              "contract_toml": "not TOML = [", "content_id": "sha256:" + "0" * 64,
                              "content_p10o_base64": ""}).encode()
        rejected = request(endpoint + "/packages", cert, "POST", invalid,
                           {"Authorization": "Bearer publisher-token", "Content-Type": "application/json"})
        assert rejected[0] == 422 and json.loads(rejected[1])["status"] == "invalid_package"
        rejected = request(endpoint + "/packages", cert, "POST", invalid,
                           {"Authorization": "Bearer wrong-token", "Content-Type": "application/json"})
        assert rejected[0] == 401 and json.loads(rejected[1])["status"] == "unauthorized"
        invalid_object = json.dumps({"protocol": "vix-package-publication-v1", "registry": "vix",
                                     "publisher": "acme", "package": "answer", "version": "1.0.0",
                                     "contract_toml": (publisher / "vix.package.toml").read_text(),
                                     "content_id": "sha256:" + hashlib.sha256(b"not P10O").hexdigest(),
                                     "content_p10o_base64": base64.b64encode(b"not P10O").decode()}).encode()
        rejected = request(endpoint + "/packages", cert, "POST", invalid_object,
                           {"Authorization": "Bearer publisher-token", "Content-Type": "application/json"})
        assert rejected[0] == 422 and json.loads(rejected[1])["status"] == "invalid_package"
        assert not (data_root / "metadata/v1/registries/vix/head.toml").exists()
        published = run(["vix", "publish"], publisher, env)
        assert "Published acme/answer@1.0.0" in published.stdout
        catalog_status, catalog_body = request(endpoint + "/api/v1/catalog", cert)
        assert catalog_status == 200, (catalog_status, catalog_body)
        catalog = json.loads(catalog_body)
        assert catalog["total"] == 1 and catalog["packages"][0]["identity"] == "acme/answer"
        searched = json.loads(request(endpoint + "/api/v1/catalog?q=answer&sort=popular&page=1", cert)[1])
        assert searched["total"] == 1 and searched["packages"][0]["identity"] == "acme/answer"
        publisher_status, publisher_body = request(endpoint + "/api/v1/catalog/publishers/acme", cert)
        assert publisher_status == 200 and json.loads(publisher_body)["packages"] == 1
        stats_status, stats_body = request(endpoint + "/api/v1/stats", cert)
        assert stats_status == 200 and json.loads(stats_body)["packages"] == 1
        details_status, details_body = request(endpoint + "/api/v1/catalog/acme/answer", cert)
        assert details_status == 200
        details = json.loads(details_body)
        assert details["latest_version"] == "1.0.0" and details["downloads"] == 0
        assert details["description"] == "A tiny library that returns the answer."
        assert details["license"] == "MIT OR Apache-2.0"
        assert details["repository"] == "https://github.com/acme/answer"
        assert details["homepage"] == "https://example.org/answer"
        assert details["keywords"] == ["answer", "math"]
        assert json.loads(request(endpoint + "/api/v1/catalog?q=math", cert)[1])["total"] == 1
        assert json.loads(request(endpoint + "/api/v1/catalog?q=missing-word", cert)[1])["total"] == 0
        assert details["readme"].startswith("# Answer") and details["license_text"] == "Test license text.\n"
        if frontend:
            frontend_environment = dict(env, VITE_REGISTRY_API_URL=endpoint,
                                        VIX_REGISTRY_WEB_CERT=str(cert),
                                        VIX_REGISTRY_WEB_KEY=str(tls_key))
            # Exercise the built frontend. The development server can serve
            # index.html before transforming the Vue module graph, so an
            # immediate headless-browser snapshot can observe an unrendered
            # shell despite a healthy application.
            run(["npm", "run", "build"], frontend, frontend_environment, timeout=120)
            web = subprocess.Popen(["npm", "run", "preview", "--", "--port", str(web_port),
                                    "--strictPort"], cwd=frontend, env=frontend_environment,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                   start_new_session=True)
            try:
                for _ in range(100):
                    if web.poll() is not None:
                        raise AssertionError(f"Frontend exited: {web.stderr.read()}")
                    try:
                        with urllib.request.urlopen(f"https://localhost:{web_port}/", context=
                                                    ssl.create_default_context(cafile=str(cert)), timeout=2):
                            break
                    except (OSError, ssl.SSLError):
                        time.sleep(0.05)
                else:
                    raise AssertionError("Frontend did not start")
                browser = subprocess.run([
                    "google-chrome", "--headless=new", "--no-sandbox", "--disable-gpu",
                    "--disable-dev-shm-usage", "--no-proxy-server",
                    "--ignore-certificate-errors", f"--user-data-dir={base / 'chrome-profile'}",
                    "--virtual-time-budget=6000", "--dump-dom",
                    f"https://localhost:{web_port}/acme/answer"],
                    capture_output=True, text=True, timeout=25)
                assert browser.returncode == 0, browser.stderr[-2000:]
                assert "A tiny library that returns the answer." in browser.stdout, browser.stdout[-3000:]
                assert "vix add acme/answer" in browser.stdout
                unavailable = subprocess.run([
                    "google-chrome", "--headless=new", "--no-sandbox", "--disable-gpu",
                    "--disable-dev-shm-usage", "--no-proxy-server",
                    "--ignore-certificate-errors", f"--user-data-dir={base / 'chrome-missing-version'}",
                    "--virtual-time-budget=6000", "--dump-dom",
                    f"https://localhost:{web_port}/acme/answer/versions/9.9.9"],
                    capture_output=True, text=True, timeout=25)
                assert unavailable.returncode == 0, unavailable.stderr[-2000:]
                assert "This package version is unavailable." in unavailable.stdout
            finally:
                os.killpg(web.pid, signal.SIGTERM)
                try:
                    web.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(web.pid, signal.SIGKILL)
                    web.communicate()
        version_status, version_body = request(endpoint + "/api/v1/catalog/acme/answer/versions/1.0.0", cert)
        assert version_status == 200 and json.loads(version_body)["version"] == "1.0.0"
        download_status, download_body = request(
            endpoint + "/api/v1/catalog/acme/answer/versions/1.0.0/download", cert)
        assert download_status == 200 and download_body.startswith(b"VIX-PACKAGE-CONTENT-v1")
        details_status, details_body = request(endpoint + "/api/v1/catalog/acme/answer", cert)
        assert details_status == 200 and json.loads(details_body)["downloads"] == 1
        retry = run(["vix", "publish"], publisher, env)
        assert "Up to date acme/answer@1.0.0" in retry.stdout
        wrong = dict(env, VIX_TEST_TOKEN="wrong-token")
        run(["vix", "publish"], publisher, wrong, success=False)
        source.write_text('#include "answer.hpp"\nint answer() { return 43; }\n')
        run(["vix", "publish"], publisher, env, success=False)
        source.write_text('#include "answer.hpp"\nint answer() { return 42; }\n')

        consumer = base / "consumer"
        consumer.mkdir()
        (consumer / "vix.toml").write_text('format = 1\n[project]\nname = "consumer"\n'
                                          '[[targets]]\nname = "app"\nkind = "executable"\n'
                                          'sources = ["main.cpp"]\n')
        (consumer / "main.cpp").write_text('#include <answer.hpp>\n'
                                            'int main() { return answer() == 42 ? 0 : 1; }\n')
        added = run(["vix", "add", "acme/answer", "--registry", "vix",
                     "--version", "exact=1.0.0"], consumer, env)
        assert "answer" in added.stdout, added.stdout
        lock = (consumer / "vix.lock").read_text()
        assert 'registry = "vix"' in lock and "sha256:" in lock
        objects = list((data_root / "objects/sha256").glob("*/*"))
        assert len(objects) == 1
        saved = objects[0].read_bytes()
        inconsistent = json.dumps({"protocol": "vix-package-publication-v1", "registry": "vix",
                                   "publisher": "acme", "package": "answer", "version": "9.0.0",
                                   "contract_toml": (publisher / "vix.package.toml").read_text().replace(
                                       'version = "1.0.0"', 'version = "9.0.0"'),
                                   "content_id": "sha256:" + hashlib.sha256(saved).hexdigest(),
                                   "content_p10o_base64": base64.b64encode(saved).decode()}).encode()
        mismatch = request(endpoint + "/packages", cert, "POST", inconsistent,
                           {"Authorization": "Bearer publisher-token", "Content-Type": "application/json"})
        assert mismatch[0] == 422 and json.loads(mismatch[1])["status"] == "invalid_package"
        objects[0].write_bytes(saved[:-1] + bytes([saved[-1] ^ 1]))
        run(["vix", "install"], consumer, env, success=False)
        objects[0].write_bytes(saved)
        run(["vix", "install"], consumer, env)
        counted = json.loads(request(endpoint + "/api/v1/catalog/acme/answer", cert)[1])
        assert counted["downloads"] == 2, counted
        stats = json.loads(request(endpoint + "/api/v1/stats", cert)[1])
        assert stats["downloads"] == 2 and stats["versions"] == 1, stats
        run(["vix", "build", "app"], consumer, env)
        run(["vix", "run", "app"], consumer, env)
        run(["vix", "install", "--offline"], consumer, env)
        assert any(path.name == "app" for path in (consumer / ".vix/build").rglob("app"))

        package_manifest = publisher / "vix.package.toml"
        package_manifest.write_text(package_manifest.read_text().replace('version = "1.0.0"',
                                                                 'version = "1.1.0"'))
        source.write_text('#include "answer.hpp"\nint answer() { return 44; }\n')
        upgraded = run(["vix", "publish"], publisher, env)
        assert "Published acme/answer@1.1.0" in upgraded.stdout
        compatible = base / "compatible"
        compatible.mkdir()
        (compatible / "vix.toml").write_text('format = 1\n[project]\nname = "compatible"\n'
                                            '[[targets]]\nname = "app"\nkind = "executable"\n'
                                            'sources = ["main.cpp"]\n')
        (compatible / "main.cpp").write_text('#include <answer.hpp>\n'
                                              'int main() { return answer() == 44 ? 0 : 1; }\n')
        run(["vix", "add", "acme/answer", "--registry", "vix",
             "--version", "compatible=1.0.0"], compatible, env)
        assert 'version = "1.1.0"' in (compatible / "vix.lock").read_text()
        run(["vix", "build", "app"], compatible, env)
        run(["vix", "run", "app"], compatible, env)

        wrapper = base / "wrapper"
        (wrapper / "include").mkdir(parents=True)
        (wrapper / "src").mkdir()
        dependency = ('[[packages]]\nalias = "answer"\nsource = "registry"\n'
                      'registry = "vix"\npublisher = "acme"\nname = "answer"\n'
                      'requirement = { exact = "1.0.0" }\n')
        (wrapper / "vix.package.toml").write_text(
            'format = 1\n[package]\nsource = "registry"\nregistry = "vix"\n'
            'publisher = "acme"\nname = "wrapper"\nversion = "1.0.0"\n'
            '[integration]\ntype = "native-vix"\ninclude-roots = ["include"]\n'
            '[[exports]]\nname = "core"\nproject-target = "wrapper_core"\n' + dependency)
        (wrapper / "vix.toml").write_text(
            'format = 1\n[project]\nname = "wrapper"\n[[targets]]\nname = "wrapper_core"\n'
            'kind = "static"\nsources = ["src/wrapper.cpp"]\n'
            '[targets.includes]\npublic = ["include"]\n'
            '[[targets.package-uses]]\npackage = "answer"\ntarget = "core"\n'
            'visibility = "public"\n' + dependency)
        (wrapper / "include/wrapper.hpp").write_text('#pragma once\nint wrapper();\n')
        (wrapper / "src/wrapper.cpp").write_text('#include <wrapper.hpp>\n#include <answer.hpp>\n'
                                                  'int wrapper() { return answer() + 1; }\n')
        run(["vix", "publish"], wrapper, env)
        transitive = base / "transitive"
        transitive.mkdir()
        (transitive / "vix.toml").write_text('format = 1\n[project]\nname = "transitive"\n'
                                           '[[targets]]\nname = "app"\nkind = "executable"\n'
                                           'sources = ["main.cpp"]\n')
        (transitive / "main.cpp").write_text('#include <wrapper.hpp>\n'
                                             'int main() { return wrapper() == 43 ? 0 : 1; }\n')
        run(["vix", "add", "acme/wrapper", "--registry", "vix",
             "--version", "exact=1.0.0"], transitive, env)
        assert (transitive / "vix.lock").read_text().count('source = "registry"') >= 2
        run(["vix", "build", "app"], transitive, env)
        run(["vix", "run", "app"], transitive, env)
        run(["vix", "install", "--offline"], transitive, env)

        # A transfer stopped by the client must not look like a completed download.
        package_manifest.write_text(package_manifest.read_text().replace(
            'version = "1.1.0"', 'version = "1.2.0"'))
        (publisher / "payload.bin").write_bytes(b"x" * (5 * 1024 * 1024))
        run(["vix", "publish"], publisher, env)
        context = ssl.create_default_context(cafile=str(cert))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
            raw.settimeout(5)
            raw.connect(("127.0.0.1", port))
            stream = context.wrap_socket(raw, server_hostname="localhost")
            stream.sendall(b"GET /api/v1/catalog/acme/answer/versions/1.2.0/download "
                           b"HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            assert stream.recv(512).startswith(b"HTTP/1.1 200")
            stream.close()
        time.sleep(0.5)
        partial = json.loads(request(endpoint + "/api/v1/catalog/acme/answer/versions/1.2.0", cert)[1])
        assert partial["downloads"] == 0, partial

        head = data_root / "metadata/v1/registries/vix/head.toml"
        original = head.read_bytes()
        head.write_bytes(original.replace(b'signature = "', b'signature = "00', 1))
        run(["vix", "update"], consumer, env, success=False)
        head.write_bytes(original)
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=15) == 0, process.stderr.read()
        process = subprocess.Popen([str(executable), str(config)], cwd=deployment, env=service_env,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        for _ in range(100):
            try:
                if request(endpoint + "/health", cert)[0] == 200:
                    break
            except OSError:
                time.sleep(0.05)
        else:
            raise AssertionError("Registry did not reload persisted metadata")
        assert request(endpoint + "/metadata/v1/registries/vix/head.toml", cert)[0] == 200
        first_head = (data_root / "metadata/v1/registries/vix/head.toml").read_text()
        assert 'trust-generation = 1' in first_head
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=15) == 0, process.stderr.read()
        write_trust(2, "next-key", [("local-key", public), ("next-key", next_public)])
        config.write_text(config.read_text().replace('key-id = "local-key"', 'key-id = "next-key"')
                          .replace(f'signing-key-file = "{private}"', f'signing-key-file = "{next_private}"'))
        process = subprocess.Popen([str(executable), str(config)], cwd=deployment, env=service_env,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        for _ in range(100):
            if process.poll() is not None:
                raise AssertionError(f"rotated Registry failed: {process.stderr.read()}")
            try:
                if request(endpoint + "/health", cert)[0] == 200: break
            except OSError: time.sleep(0.05)
        else: raise AssertionError("rotated Registry did not become ready")
        rotated_head = (data_root / "metadata/v1/registries/vix/head.toml").read_text()
        assert 'trust-generation = 2' in rotated_head and 'key-id = "next-key"' in rotated_head
        assert rotated_head != first_head
        run(["vix", "update"], consumer, env)
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=15) == 0, process.stderr.read()
        write_trust(3, "next-key", [("local-key", public), ("next-key", next_public)], signer=private)
        forged = subprocess.run([str(executable), str(config)], cwd=deployment, env=service_env,
                                capture_output=True, text=True, timeout=10)
        assert forged.returncode != 0 and "recovery signature is invalid" in forged.stderr
        write_trust(3, "next-key", [("next-key", next_public)])
        process = subprocess.Popen([str(executable), str(config)], cwd=deployment, env=service_env,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        for _ in range(100):
            if process.poll() is not None:
                raise AssertionError(f"retired-key Registry failed: {process.stderr.read()}")
            try:
                if request(endpoint + "/health", cert)[0] == 200: break
            except OSError: time.sleep(0.05)
        else: raise AssertionError("retired-key Registry did not become ready")
        run(["vix", "update"], consumer, env)
        if os.environ.get("REGISTRY_ONLINE_BACKUP_FIXTURE"):
            # The encrypted remote is local to this fixture. The source service
            # stays live during capture; restoration starts from empty paths.
            rclone_config = base / "rclone.conf"
            secret = run(["rclone", "obscure", "fixture-backup-password"], ROOT, env).stdout.strip()
            s3_endpoint = os.environ.get("REGISTRY_BACKUP_S3_ENDPOINT")
            disk = (f'[disk]\ntype = s3\nprovider = Other\naccess_key_id = fixture\n'
                    f'secret_access_key = fixture\nendpoint = {s3_endpoint}\n'
                    'force_path_style = true\n') if s3_endpoint else f'[disk]\ntype = local\n'
            target = 'disk:registry-fixture/backup' if s3_endpoint else f'disk:{base / "encrypted-remote"}'
            rclone_config.write_text(
                disk + f'\n[encrypted]\ntype = crypt\nremote = {target}\npassword = {secret}\n')
            rclone_config.chmod(0o600)
            backup_env = dict(env, RCLONE_CONFIG=str(rclone_config))
            backup = ROOT / "deploy/online_backup.py"
            creation_script = (ROOT / "tests/online_backup_race.py"
                               if os.environ.get("REGISTRY_BACKUP_RACE_FIXTURE") else backup)
            race_options = (["--publisher", str(publisher), "--vix", str(Path(env.get("VIX_CLI_UNDER_TEST") or shutil.which("vix")))]
                            if os.environ.get("REGISTRY_BACKUP_RACE_FIXTURE") else [])
            created = run(["/usr/bin/python3.12", str(creation_script),
                           *([] if race_options else ["create"]), *race_options,
                           "--data-root", str(data_root), "--signing-key", str(next_private),
                           "--registry-id", "vix", "--staging-root", str(base / "staging"),
                           "--remote", "encrypted:registry",
                           "--recovery-public-key", str(recovery_public),
                           "--validator", str(executable), "--registry-config", str(config)],
                          ROOT, backup_env, timeout=120)
            generation = json.loads(created.stdout)["generation"]
            if race_options:
                assert 'version = "1.3.0"' in package_manifest.read_text()
            restored_data, restored_key = base / "restored", base / "restored.raw"
            restored = ["/usr/bin/python3.12", str(backup), "restore",
                        "--data-root", str(restored_data), "--signing-key", str(restored_key),
                        "--generation", generation, "--minimum-sequence", "1",
                        "--remote", "encrypted:registry",
                        "--recovery-public-key", str(recovery_public),
                        "--validator", str(executable), "--registry-config", str(config)]
            run(restored, ROOT, backup_env, timeout=120)
            assert restored_key.read_bytes() == next_private.read_bytes()
            assert (restored_data / "platform.sqlite").is_file()
            assert len(list((restored_data / "objects/sha256").glob("*/*"))) >= 2
            source_history = sorted((data_root / "metadata/v1/registries/vix/snapshots").rglob("*.toml"))
            restored_history = sorted((restored_data / "metadata/v1/registries/vix/snapshots").rglob("*.toml"))
            assert len(source_history) > 2 and len(restored_history) == len(source_history)
            run(restored, ROOT, backup_env, success=False, timeout=120)
            too_old = restored.copy()
            too_old[too_old.index("--data-root") + 1] = str(base / "too-old-data")
            too_old[too_old.index("--signing-key") + 1] = str(base / "too-old-key")
            too_old[too_old.index("--minimum-sequence") + 1] = "999999999"
            run(too_old, ROOT, backup_env, success=False, timeout=120)
            assert not (base / "too-old-data").exists()
            signed_head = tomllib.loads((data_root / "metadata/v1/registries/vix/head.toml").read_text())
            observation = (data_root / "metadata/v1/registries/vix/snapshots" /
                           str(signed_head["sequence"]) / "sha256" /
                           signed_head["snapshot-digest"].removeprefix("sha256:") /
                           "publishers/acme/packages/answer.toml")
            original_observation = observation.read_bytes()
            assert b'version = "1.0.0"' in original_observation
            observation.write_bytes(original_observation.replace(
                b'version = "1.0.0"', b'version = "9.0.0"', 1))
            try:
                invalid_backup = run(["/usr/bin/python3.12", str(backup), "create",
                                      "--data-root", str(data_root), "--signing-key", str(next_private),
                                      "--registry-id", "vix", "--staging-root", str(base / "staging"),
                                      "--remote", "encrypted:registry",
                                      "--recovery-public-key", str(recovery_public),
                                      "--validator", str(executable), "--registry-config", str(config)],
                                     ROOT, backup_env, success=False, timeout=120)
                assert "Registry rejected" in invalid_backup.stderr
            finally:
                observation.write_bytes(original_observation)
            second = run(["/usr/bin/python3.12", str(backup), "create",
                          "--data-root", str(data_root), "--signing-key", str(next_private),
                          "--registry-id", "vix", "--staging-root", str(base / "staging"),
                          "--remote", "encrypted:registry",
                          "--recovery-public-key", str(recovery_public),
                          "--validator", str(executable), "--registry-config", str(config)],
                         ROOT, backup_env, timeout=120)
            second_generation = json.loads(second.stdout)["generation"]
            incomplete_generation = time.strftime("%Y%m%d%H%M%S", time.gmtime()) + "-abcdef123456"
            partial_manifest = base / "partial-manifest.json"
            partial_manifest.write_text("{}\n")
            run(["rclone", "copyto", str(partial_manifest),
                 "encrypted:registry/generations/" + incomplete_generation + "/manifest.json"],
                ROOT, backup_env, timeout=120)
            prune_command = ["/usr/bin/python3.12", str(backup), "prune",
                             "--staging-root", str(base / "staging"), "--remote", "encrypted:registry",
                             "--daily", "1", "--weekly", "0", "--monthly", "0"]
            run(prune_command, ROOT, backup_env, success=False, timeout=120)
            discard_command = ["/usr/bin/python3.12", str(backup), "discard-incomplete",
                               "--staging-root", str(base / "staging"), "--remote", "encrypted:registry",
                               "--generation", second_generation]
            run(discard_command, ROOT, backup_env, success=False, timeout=120)
            run(["rclone", "copyto", str(partial_manifest),
                 "encrypted:unprotected/generations/" + incomplete_generation + "/manifest.json"],
                ROOT, backup_env, timeout=120)
            unprotected = discard_command.copy()
            unprotected[unprotected.index("--remote") + 1] = "encrypted:unprotected"
            unprotected[-1] = incomplete_generation
            refused = run(unprotected, ROOT, backup_env, success=False, timeout=120)
            assert "no other complete generation" in refused.stderr
            discard_command[-1] = incomplete_generation
            discarded = run(discard_command, ROOT, backup_env, timeout=120)
            assert json.loads(discarded.stdout)["result"] == "discarded-incomplete"
            pruned = run(prune_command, ROOT, backup_env, timeout=120)
            assert json.loads(pruned.stdout)["retained"] == [second_generation]
            assert json.loads(pruned.stdout)["generations_removed"] == 1
            backup_status = run(["/usr/bin/python3.12", str(backup), "status",
                                 "--remote", "encrypted:registry", "--max-age-hours", "1"],
                                ROOT, backup_env, timeout=120)
            assert json.loads(backup_status.stdout)["result"] == "fresh"
            operations = run(["/usr/bin/python3.12", str(ROOT / "deploy/registry_status.py"),
                              "--api-url", endpoint, "--data-root", str(data_root),
                              "--certificate", str(cert), "--backup-remote", "encrypted:registry",
                              "--minimum-free-bytes", "0", "--minimum-free-inodes", "0"],
                             ROOT, backup_env, success=False, timeout=120)
            operational_status = json.loads(operations.stdout)
            assert operational_status["health"]["ok"] and operational_status["ready"]["ok"]
            assert operational_status["backup"]["ok"] and not operational_status["certificate"]["ok"]
            second_restore = restored.copy()
            second_restore[second_restore.index("--data-root") + 1] = str(base / "second-data")
            second_restore[second_restore.index("--signing-key") + 1] = str(base / "second-key")
            second_restore[second_restore.index("--generation") + 1] = second_generation
            run(second_restore, ROOT, backup_env, timeout=120)
            assert len(list((base / "second-data/objects/sha256").glob("*/*"))) >= 2
            forged = base / "forged-manifest.json"
            forged.write_text('{"format":1,"files":{}}\n')
            run(["rclone", "copyto", str(forged),
                 "encrypted:registry/generations/" + second_generation + "/manifest.json"],
                ROOT, backup_env)
            refused = second_restore.copy()
            refused[refused.index("--data-root") + 1] = str(base / "refused-data")
            refused[refused.index("--signing-key") + 1] = str(base / "refused-key")
            run(refused, ROOT, backup_env, success=False, timeout=120)
            assert not (base / "refused-data").exists()
            process.send_signal(signal.SIGTERM)
            assert process.wait(timeout=15) == 0, process.stderr.read()
            restored_config = base / "restored.toml"
            restored_config.write_text(config.read_text().replace(str(data_root), str(restored_data))
                                       .replace(str(next_private), str(restored_key)))
            process = subprocess.Popen([str(executable), str(restored_config)], cwd=deployment,
                                       env=service_env, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, text=True)
            for _ in range(100):
                if process.poll() is not None:
                    raise AssertionError(f"restored Registry failed: {process.stderr.read()}")
                try:
                    if request(endpoint + "/ready", cert)[0] == 200: break
                except OSError: time.sleep(0.05)
            else: raise AssertionError("restored Registry did not become ready")
            restored_catalog = json.loads(request(endpoint + "/api/v1/catalog", cert)[1])
            assert restored_catalog["total"] == 2
            assert request(endpoint + "/api/v1/catalog/acme/answer/versions/1.1.0/download", cert)[0] == 200
        if os.environ.get("REGISTRY_STORAGE_FIXTURE"):
            process.send_signal(signal.SIGTERM)
            assert process.wait(timeout=15) == 0, process.stderr.read()
            limited_config = base / "storage-limited.toml"
            limited_config.write_text(config.read_text().replace(
                'maximum-publication-bytes = 8388608',
                'maximum-publication-bytes = 8388608\nminimum-free-bytes = 1099511627776'))
            before = (data_root / "metadata/v1/registries/vix/head.toml").read_bytes()
            process = subprocess.Popen([str(executable), str(limited_config)], cwd=deployment,
                                       env=service_env, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, text=True)
            for _ in range(100):
                if process.poll() is not None:
                    raise AssertionError(f"storage-limited Registry failed: {process.stderr.read()}")
                try:
                    if request(endpoint + "/health", cert)[0] == 200: break
                except OSError: time.sleep(0.05)
            else: raise AssertionError("storage-limited Registry did not start")
            assert request(endpoint + "/ready", cert)[0] == 503
            current_version = '1.3.0' if os.environ.get("REGISTRY_BACKUP_RACE_FIXTURE") else '1.2.0'
            package_manifest.write_text(package_manifest.read_text().replace(
                f'version = "{current_version}"', 'version = "1.4.0"'))
            refused = run(["vix", "publish"], publisher, env, success=False)
            assert "insufficient_storage" in refused.stderr or "507" in refused.stderr
            assert (data_root / "metadata/v1/registries/vix/head.toml").read_bytes() == before
        print("Registry end-to-end passed: versions, metadata, signed resolution, recovery-key rotation and retirement, integrity rejection, completed and interrupted downloads, build, run, offline reuse, restart" +
              (", live frontend package page" if frontend else "") +
              (", encrypted online backup and populated restore" if os.environ.get("REGISTRY_ONLINE_BACKUP_FIXTURE") else "") +
              (", concurrent publication retry" if os.environ.get("REGISTRY_BACKUP_RACE_FIXTURE") else "") +
              (", storage admission" if os.environ.get("REGISTRY_STORAGE_FIXTURE") else ""))
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
