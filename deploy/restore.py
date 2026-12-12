#!/usr/bin/env python3
"""Restore a cold Registry backup only into absent destinations."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


def digest(path: Path) -> str:
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", type=Path)
    parser.add_argument("data_root", type=Path)
    parser.add_argument("signing_key", type=Path)
    args = parser.parse_args()
    if subprocess.run(["systemctl", "is-active", "--quiet", "vix-registry"], check=False).returncode == 0:
        raise SystemExit("Stop vix-registry.service before restoring")
    if args.data_root.exists() or args.data_root.is_symlink() or args.signing_key.exists() or args.signing_key.is_symlink():
        raise SystemExit("Restore destinations must not exist; preserve the old data for rollback")
    backup = args.backup.resolve(strict=True)
    if any(path.is_symlink() for path in backup.rglob("*")):
        raise SystemExit("Backup contains a symbolic link")
    manifest = json.loads((backup / "manifest.json").read_text())
    if manifest.get("format") != 1 or not isinstance(manifest.get("files"), dict):
        raise SystemExit("Unsupported backup manifest")
    actual = {str(path.relative_to(backup)) for path in backup.rglob("*") if path.is_file()}
    if actual != set(manifest["files"]) | {"manifest.json"}:
        raise SystemExit("Backup file list differs from manifest")
    for relative, expected in manifest["files"].items():
        path = backup / relative
        if Path(relative).is_absolute() or ".." in Path(relative).parts or path.is_symlink() or not path.is_file() or digest(path) != expected:
            raise SystemExit(f"Backup file failed verification: {relative}")
    os.umask(0o077)
    args.data_root.parent.mkdir(parents=True, exist_ok=True)
    args.signing_key.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(backup / "data", args.data_root, symlinks=False)
    shutil.copy2(backup / "signing.raw", args.signing_key)
    args.signing_key.chmod(0o600)
    print(f"Restored {len(manifest['files'])} verified files. Check ownership before starting the service.")


if __name__ == "__main__":
    main()
