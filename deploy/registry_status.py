#!/usr/bin/env python3
"""Bounded operational status probe for one Vix Registry VPS."""

import argparse
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request


def check_http(base: str, path: str) -> dict:
    start = time.monotonic()
    try:
        with urllib.request.urlopen(base.rstrip("/") + path, timeout=5) as response:
            code = response.status
            response.read(4096)
    except urllib.error.HTTPError as error:
        code = error.code
    except (OSError, ssl.SSLError) as error:
        return {"ok": False, "error": type(error).__name__}
    return {"ok": code == 200, "status": code,
            "latency_ms": round((time.monotonic() - start) * 1000)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api-url", required=True)
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--certificate", type=Path, required=True)
    parser.add_argument("--backup-remote", required=True)
    parser.add_argument("--minimum-free-bytes", type=int, default=512 * 1024 * 1024)
    parser.add_argument("--minimum-free-inodes", type=int, default=10000)
    parser.add_argument("--max-backup-age-hours", type=int, default=26)
    args = parser.parse_args()
    stats = os.statvfs(args.data_root)
    free_bytes = stats.f_bavail * stats.f_frsize
    free_inodes = stats.f_favail
    result = {"health": check_http(args.api_url, "/health"),
              "ready": check_http(args.api_url, "/ready"),
              "storage": {"free_bytes": free_bytes, "free_inodes": free_inodes,
                          "ok": free_bytes >= args.minimum_free_bytes and
                                free_inodes >= args.minimum_free_inodes}}
    certificate = subprocess.run(["/usr/bin/openssl", "x509", "-in", str(args.certificate),
                                  "-noout", "-checkend", str(14 * 86400)],
                                 capture_output=True, timeout=10)
    result["certificate"] = {"ok": certificate.returncode == 0,
                             "minimum_remaining_days": 14}
    backup = subprocess.run([sys.executable, str(Path(__file__).with_name("online_backup.py")),
                             "status", "--remote", args.backup_remote,
                             "--max-age-hours", str(args.max_backup_age_hours)],
                            capture_output=True, text=True, timeout=60)
    try:
        result["backup"] = json.loads(backup.stdout)
    except json.JSONDecodeError:
        result["backup"] = {"result": "unavailable"}
    result["backup"]["ok"] = backup.returncode == 0
    result["ok"] = all(result[name]["ok"] for name in
                       ("health", "ready", "storage", "certificate", "backup"))
    print(json.dumps(result, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, subprocess.TimeoutExpired, ValueError) as error:
        print(json.dumps({"ok": False, "error": type(error).__name__}))
        raise SystemExit(1)
