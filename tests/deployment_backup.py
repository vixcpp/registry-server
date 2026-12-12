#!/usr/bin/env python3
"""Verify cold backup, restore, integrity rejection and destination preservation."""
import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]


def run(script: str, args: list[Path], environment: dict[str, str], expected: int = 0):
    result = subprocess.run(["/usr/bin/python3", str(ROOT / "deploy" / script),
                             *map(str, args)], env=environment, text=True,
                            capture_output=True, timeout=10)
    assert (result.returncode == 0) == (expected == 0), result.stderr
    return result


with tempfile.TemporaryDirectory(prefix="vix-registry-backup-") as directory:
    base = Path(directory)
    fake_bin = base / "bin"
    fake_bin.mkdir()
    systemctl = fake_bin / "systemctl"
    systemctl.write_text("#!/bin/sh\nexit 3\n")
    systemctl.chmod(0o755)
    environment = dict(os.environ, PATH=str(fake_bin) + os.pathsep + os.environ.get("PATH", ""))
    data = base / "data"
    (data / "objects" / "sha256").mkdir(parents=True)
    (data / "objects" / "sha256" / "object").write_bytes(b"immutable artifact")
    (data / "platform.sqlite").write_bytes(b"fixture database")
    signing_key = base / "signing.raw"
    signing_key.write_bytes(b"fixture key, never production material")
    backup = base / "backup"
    run("backup.py", [data, signing_key, backup], environment)
    restored = base / "restored-data"
    restored_key = base / "restored-signing.raw"
    run("restore.py", [backup, restored, restored_key], environment)
    assert (restored / "objects" / "sha256" / "object").read_bytes() == b"immutable artifact"
    assert restored_key.read_bytes() == signing_key.read_bytes()
    assert restored_key.stat().st_mode & 0o777 == 0o600
    run("restore.py", [backup, restored, restored_key], environment, expected=1)
    (backup / "data" / "platform.sqlite").write_bytes(b"tampered")
    refused_data = base / "refused-data"
    run("restore.py", [backup, refused_data, base / "refused-key"], environment, expected=1)
    assert not refused_data.exists()
    print("Cold backup and verified restore passed; tampering and overwrite rejected")
