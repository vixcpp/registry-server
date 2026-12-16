#!/usr/bin/env python3
"""Parse the shipped systemd and Nginx configuration with disposable paths."""

from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy"
for command in ("openssl", "nginx", "systemd-analyze", "logrotate"):
    if shutil.which(command) is None:
        raise SystemExit(f"deployment syntax check requires {command}")

with tempfile.TemporaryDirectory(prefix="registry-deployment-syntax-") as temporary:
    work = Path(temporary)
    certificate, private = work / "fixture.pem", work / "fixture.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "1", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost", "-keyout", str(private),
                    "-out", str(certificate)], check=True, capture_output=True)

    service_names = ("vix-registry.service", "vix-registry-backup.service",
                     "vix-registry-backup.timer", "vix-registry-backup-prune.service",
                     "vix-registry-backup-prune.timer")
    services = []
    for name in service_names:
        source = (DEPLOY / name).read_text()
        source = source.replace("ExecStart=/opt/vix-registry/current/registry_server",
                                "ExecStart=/usr/bin/true")
        destination = work / name
        destination.write_text(source)
        services.append(str(destination))
    checked = subprocess.run(["systemd-analyze", "verify", *services],
                             capture_output=True, text=True)
    if checked.returncode:
        raise RuntimeError(checked.stderr)
    checked = subprocess.run(["logrotate", "-d", "-s", str(work / "logrotate.state"),
                              str(DEPLOY / "vix-registry-nginx.logrotate")],
                             capture_output=True, text=True)
    if checked.returncode:
        raise RuntimeError(checked.stderr)

    site = (DEPLOY / "nginx-api.conf").read_text()
    site = site.replace("listen 80;", "listen 127.0.0.1:18080;")
    site = site.replace("listen 443 ssl;", "listen 127.0.0.1:18443 ssl;")
    site = site.replace("/etc/letsencrypt/live/api.registry.vixcpp.com/fullchain.pem",
                        str(certificate))
    site = site.replace("/etc/letsencrypt/live/api.registry.vixcpp.com/privkey.pem",
                        str(private))
    site = site.replace("/etc/vix-registry/backend.pem", str(certificate))
    site = site.replace("/var/log/nginx/vix-registry-api.access.log", str(work / "access.log"))
    (work / "site.conf").write_text(site)
    (work / "nginx.conf").write_text(
        f"pid {work / 'nginx.pid'};\nerror_log {work / 'error.log'};\n"
        f"events {{}}\nhttp {{\naccess_log {work / 'default-access.log'};\n"
        f"include {DEPLOY / 'nginx-http.conf'};\n"
        f"include {work / 'site.conf'};\n}}\n")
    checked = subprocess.run(["nginx", "-t", "-c", str(work / "nginx.conf"),
                              "-p", str(work)], capture_output=True, text=True)
    if checked.returncode:
        raise RuntimeError(checked.stderr)

print("Registry systemd, Nginx and logrotate configuration syntax passed")
