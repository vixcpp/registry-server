#!/usr/bin/env python3
"""Cold, verified Registry backup. Stop vix-registry.service first."""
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


def ensure_stopped() -> None:
    result = subprocess.run(["systemctl", "is-active", "--quiet", "vix-registry"], check=False)
    if result.returncode == 0:
        raise SystemExit("Stop vix-registry.service before creating a consistent backup")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data_root", type=Path)
    parser.add_argument("signing_key", type=Path)
    parser.add_argument("destination", type=Path)
    arguments = parser.parse_args()
    ensure_stopped()
    source = arguments.data_root.resolve(strict=True)
    key = arguments.signing_key.resolve(strict=True)
    if arguments.data_root.is_symlink() or arguments.signing_key.is_symlink() or not key.is_file():
        raise SystemExit("Data root and signing key must be real paths")
    for path in source.rglob("*"):
        if path.is_symlink():
            raise SystemExit(f"Refusing symbolic link in Registry data: {path}")
    os.umask(0o077)
    target = arguments.destination
    if target.exists() or target.is_symlink():
        raise SystemExit("Backup destination already exists")
    target.mkdir(mode=0o700, parents=True)
    try:
        shutil.copytree(source, target / "data", symlinks=False)
        shutil.copy2(key, target / "signing.raw")
        (target / "signing.raw").chmod(0o600)
        files = {str(path.relative_to(target)): digest(path) for path in target.rglob("*") if path.is_file()}
        (target / "manifest.json").write_text(json.dumps({"format": 1, "files": files}, indent=2) + "\n")
        (target / "manifest.json").chmod(0o600)
        for relative, expected in files.items():
            if digest(target / relative) != expected:
                raise RuntimeError(f"Backup verification failed: {relative}")
        print(f"Backed up {len(files)} files to {target}")
    except Exception:
        shutil.rmtree(target)
        raise


if __name__ == "__main__":
    main()
