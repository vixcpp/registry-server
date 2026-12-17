#!/usr/bin/env python3
"""Publish a real package exactly between SQLite capture and head recheck."""

import argparse
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))
import online_backup


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--publisher", type=Path, required=True)
parser.add_argument("--vix", type=Path, required=True)
parser.add_argument("--data-root", type=Path, required=True)
parser.add_argument("--signing-key", type=Path, required=True)
parser.add_argument("--registry-id", required=True)
parser.add_argument("--staging-root", type=Path, required=True)
parser.add_argument("--remote", required=True)
parser.add_argument("--recovery-public-key", type=Path, required=True)
parser.add_argument("--validator", type=Path, required=True)
parser.add_argument("--registry-config", type=Path, required=True)
args = parser.parse_args()

manifest = args.publisher / "vix.package.toml"
before = manifest.read_text()
assert 'version = "1.2.0"' in before
manifest.write_text(before.replace('version = "1.2.0"', 'version = "1.3.0"'))
capture = online_backup.database_snapshot
calls = 0


def publish_after_first_snapshot(source: Path, destination: Path) -> None:
    global calls
    capture(source, destination)
    calls += 1
    if calls == 1:
        published = subprocess.run([str(args.vix), "publish"], cwd=args.publisher,
                                   env=os.environ, capture_output=True, text=True, timeout=120)
        if published.returncode or "Published acme/answer@1.3.0" not in published.stdout:
            raise RuntimeError("concurrent publication failed: " + published.stderr[-500:])


online_backup.database_snapshot = publish_after_first_snapshot
online_backup.create(args)
if calls < 2:
    raise AssertionError("backup did not retry after the signed head changed")
