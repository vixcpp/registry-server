#!/usr/bin/env python3
"""Exercise populated online backup through a disposable S3-compatible fixture."""

import os
import logging
from pathlib import Path
import socket
import subprocess
import sys

import boto3
from moto.server import ThreadedMotoServer


ROOT = Path(__file__).resolve().parents[1]
with socket.socket() as probe:
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]

server = ThreadedMotoServer(ip_address="127.0.0.1", port=port)
logging.getLogger("werkzeug").setLevel(logging.ERROR)
server.start()
try:
    endpoint = f"http://127.0.0.1:{port}"
    client = boto3.client("s3", endpoint_url=endpoint,
                          aws_access_key_id="fixture", aws_secret_access_key="fixture",
                          region_name="us-east-1")
    client.create_bucket(Bucket="registry-fixture")
    environment = dict(os.environ, REGISTRY_ONLINE_BACKUP_FIXTURE="1",
                       REGISTRY_BACKUP_S3_ENDPOINT=endpoint)
    if not environment.get("RIX_GIT_MIRROR"):
        raise SystemExit("set RIX_GIT_MIRROR to the locked local Rix mirror")
    result = subprocess.run([sys.executable, str(ROOT / "tests/registry_e2e.py")],
                            cwd=ROOT, env=environment, timeout=600, check=False)
    if result.returncode:
        raise SystemExit(result.returncode)
    print("S3-compatible encrypted backup fixture passed; live Cloudflare R2 remains unverified")
finally:
    server.stop()
