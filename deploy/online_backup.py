#!/usr/bin/env python3
"""Create or restore an encrypted, content-addressed online Registry checkpoint.

Requires Python 3.11+, cryptography, SQLite and a configured rclone crypt remote.
The crypt remote may wrap a Cloudflare R2 S3 remote or a local test fixture.
"""

import argparse
from contextlib import closing
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
import tomllib
import uuid
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


DIGEST = re.compile(r"sha256:([0-9a-f]{64})\Z")
IDENTITY = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]*\Z")
GENERATION = re.compile(r"[0-9]{14}-[0-9a-f]{12}\Z")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def field(name: str, value: str | int) -> bytes:
    encoded_name, encoded_value = name.encode(), str(value).encode()
    return (str(len(encoded_name)).encode() + b":" + encoded_name +
            str(len(encoded_value)).encode() + b":" + encoded_value)


def signed_payload(head: dict) -> bytes:
    version = head["format"]
    if version not in (1, 2):
        raise ValueError("unsupported signed head format")
    result = f"VIX-REGISTRY-HEAD-v{version}\n".encode()
    for name in ("format", "registry-id", "sequence", "snapshot-digest",
                 "authority-id", "key-id"):
        result += field(name, head[name])
    if version == 2:
        result += field("trust-generation", head["trust-generation"])
    return result


def safe_file(root: Path, relative: str) -> Path:
    path = Path(relative)
    if path.is_absolute() or not path.parts or any(part in (".", "..") for part in path.parts):
        raise ValueError(f"unsafe backup path: {relative}")
    current = root
    for part in path.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"backup path contains a symbolic link: {relative}")
    if not current.is_file():
        raise ValueError(f"backup file is absent: {relative}")
    return current


def signed_inventory(data: Path, key: Path, registry: str,
                     head_bytes: bytes, recovery_public: Path | None) -> tuple[int, set[str]]:
    if not IDENTITY.fullmatch(registry) or registry in (".", ".."):
        raise ValueError("invalid registry identity")
    head = tomllib.loads(head_bytes.decode())
    if head["registry-id"] != registry or not isinstance(head["sequence"], int) or head["sequence"] < 1:
        raise ValueError("signed head registry or sequence differs")
    match = DIGEST.fullmatch(head["snapshot-digest"])
    if not match:
        raise ValueError("invalid signed snapshot digest")
    key_bytes = safe_file(key.parent, key.name).read_bytes()
    if len(key_bytes) != 32:
        raise ValueError("signing key must be 32 raw bytes")
    signer = Ed25519PrivateKey.from_private_bytes(key_bytes).public_key()
    base = f"metadata/v1/registries/{registry}"
    files = {f"{base}/head.toml"}
    if head["format"] == 2:
        if recovery_public is None:
            raise ValueError("the independent recovery public key is required for rotated heads")
        generation = head["trust-generation"]
        if not isinstance(generation, int) or generation < 1:
            raise ValueError("invalid trust generation")
        trust_rel = f"{base}/trust/{generation}.toml"
        trust = tomllib.loads(safe_file(data, trust_rel).read_text())
        entries = trust["keys"]
        payload = b"VIX-REGISTRY-TRUST-v1\n"
        for name, value in (("format", trust["format"]), ("registry-id", trust["registry-id"]),
                            ("authority-id", trust["authority-id"]), ("generation", trust["generation"]),
                            ("active-key-id", trust["active-key-id"]), ("key-count", len(entries))):
            payload += field(name, value)
        for entry in entries:
            payload += field("key-id", entry["id"]) + field("public-key", entry["public-key"])
        recovery_bytes = safe_file(recovery_public.parent, recovery_public.name).read_bytes()
        if len(recovery_bytes) != 32:
            raise ValueError("recovery public key must be 32 raw bytes")
        Ed25519PublicKey.from_public_bytes(recovery_bytes).verify(bytes.fromhex(trust["signature"]), payload)
        if trust["registry-id"] != registry or trust["authority-id"] != head["authority-id"] or \
                trust["generation"] != generation:
            raise ValueError("recovery trust manifest differs from signed head")
        keys = {entry["id"]: entry["public-key"] for entry in entries}
        if trust["active-key-id"] != head["key-id"] or head["key-id"] not in keys:
            raise ValueError("signed head key is not recovery-authorized")
        authorized = Ed25519PublicKey.from_public_bytes(bytes.fromhex(keys[head["key-id"]]))
        if authorized.public_bytes_raw() != signer.public_bytes_raw():
            raise ValueError("backup signer differs from recovery-authorized key")
        files.add(trust_rel)
    else:
        authorized = signer
    authorized.verify(bytes.fromhex(head["signature"]), signed_payload(head))

    snapshot_rel = f"{base}/snapshots/{head['sequence']}/sha256/{match.group(1)}/snapshot.toml"
    snapshot = tomllib.loads(safe_file(data, snapshot_rel).read_text())
    if snapshot["registry-id"] != registry or snapshot["sequence"] != head["sequence"]:
        raise ValueError("signed snapshot identity differs")
    canonical = b"VIX-REGISTRY-SNAPSHOT-v1\n"
    for name, value in (("format", 1), ("registry-id", registry),
                        ("sequence", head["sequence"]), ("package-count", len(snapshot["packages"]))):
        canonical += field(name, value)
    files.add(snapshot_rel)
    previous_package = None
    for item in snapshot["packages"]:
        publisher, package, observation = (item["publisher"], item["package-name"],
                                           item["observation-digest"])
        if not IDENTITY.fullmatch(publisher) or not IDENTITY.fullmatch(package) or \
                not DIGEST.fullmatch(observation):
            raise ValueError("invalid signed snapshot entry")
        if previous_package is not None and (publisher, package) <= previous_package:
            raise ValueError("signed snapshot entries are unsorted or repeated")
        previous_package = (publisher, package)
        canonical += field("publisher", publisher) + field("package-name", package) + \
                     field("observation-digest", observation)
        observation_rel = (f"{base}/snapshots/{head['sequence']}/sha256/{match.group(1)}/"
                           f"publishers/{publisher}/packages/{package}.toml")
        document = tomllib.loads(safe_file(data, observation_rel).read_text())
        if (document["registry-id"] != registry or document["sequence"] != head["sequence"] or
                document["snapshot-digest"] != head["snapshot-digest"] or
                document["publisher"] != publisher or document["package-name"] != package):
            raise ValueError("signed observation identity differs")
        files.add(observation_rel)
        for release in document["releases"]:
            content = DIGEST.fullmatch(release["content-id"])
            if not content:
                raise ValueError("invalid signed content identity")
            object_rel = f"objects/sha256/{content.group(1)[:2]}/{content.group(1)[2:]}"
            if file_hash(safe_file(data, object_rel)) != content.group(1):
                raise ValueError("signed package object digest differs")
            files.add(object_rel)
    if sha256(canonical) != match.group(1):
        raise ValueError("signed snapshot digest differs")
    return head["sequence"], files


def historical_metadata(data: Path, registry: str, sequence: int,
                        trust_generation: int) -> set[str]:
    base = Path("metadata/v1/registries") / registry
    result: set[str] = set()
    snapshots = data / base / "snapshots"
    if snapshots.is_symlink():
        raise ValueError("signed snapshot root is a symbolic link")
    if snapshots.exists():
        for directory, folders, names in os.walk(snapshots, followlinks=False):
            for name in folders:
                if (Path(directory) / name).is_symlink():
                    raise ValueError("signed metadata contains a symbolic-link directory")
            for name in names:
                path = Path(directory) / name
                if path.is_symlink():
                    raise ValueError("signed metadata contains a symbolic-link file")
                if ".pending." in name:
                    continue
                parts = path.relative_to(snapshots).parts
                if len(parts) not in (4, 7) or not parts[0].isdigit() or \
                        int(parts[0]) < 1 or parts[1] != "sha256" or \
                        not re.fullmatch(r"[0-9a-f]{64}", parts[2]) or \
                        (len(parts) == 4 and parts[3] != "snapshot.toml") or \
                        (len(parts) == 7 and (parts[3] != "publishers" or
                         not IDENTITY.fullmatch(parts[4]) or parts[5] != "packages" or
                         not parts[6].endswith(".toml") or
                         not IDENTITY.fullmatch(parts[6][:-5]))):
                    raise ValueError("unexpected signed metadata path")
                if int(parts[0]) > sequence:
                    continue
                relative = str(path.relative_to(data))
                safe_file(data, relative)
                result.add(relative)
    trust = data / base / "trust"
    if trust.is_symlink():
        raise ValueError("recovery trust root is a symbolic link")
    if trust.exists():
        for path in trust.iterdir():
            if path.is_symlink():
                raise ValueError("recovery trust metadata is a symbolic link")
            if path.name.endswith(".pending") or ".pending." in path.name:
                continue
            if not path.name.endswith(".toml") or not path.name[:-5].isdigit() or \
                    int(path.name[:-5]) < 1:
                raise ValueError("unexpected recovery trust metadata path")
            if int(path.name[:-5]) > trust_generation:
                continue
            relative = str(path.relative_to(data))
            safe_file(data, relative)
            result.add(relative)
    return result


def rclone(*args: str, output: bool = False) -> bytes:
    result = subprocess.run(["rclone", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            check=False, timeout=900)
    if result.returncode:
        raise RuntimeError(f"encrypted backup transfer failed ({result.returncode}): " +
                           result.stderr.decode(errors="replace")[-500:])
    return result.stdout if output else b""


def generation_manifest(remote: str, generation: str) -> dict:
    if not GENERATION.fullmatch(generation):
        raise ValueError("invalid backup generation")
    prefix = remote.rstrip("/") + "/generations/" + generation
    complete = json.loads(rclone("cat", prefix + "/complete.json", output=True))
    manifest_bytes = rclone("cat", prefix + "/manifest.json", output=True)
    if complete != {"format": 1, "generation": generation,
                    "manifest_sha256": sha256(manifest_bytes)}:
        raise ValueError("backup generation is incomplete or altered")
    manifest = json.loads(manifest_bytes)
    if manifest.get("format") != 1 or manifest.get("generation") != generation or \
            not isinstance(manifest.get("sequence"), int) or manifest["sequence"] < 1 or \
            not isinstance(manifest.get("created_at"), int) or manifest["created_at"] < 1 or \
            not isinstance(manifest.get("registry_id"), str) or \
            not IDENTITY.fullmatch(manifest["registry_id"]) or \
            not re.fullmatch(r"[0-9a-f]{64}", manifest.get("head_sha256", "")) or \
            not isinstance(manifest.get("files"), dict):
        raise ValueError("invalid backup generation manifest")
    for relative, digest in manifest["files"].items():
        path = Path(relative)
        if path.is_absolute() or not path.parts or any(part in (".", "..") for part in path.parts) or \
                not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("unsafe backup generation inventory")
    return manifest


def completed_generations(remote: str) -> dict[str, dict]:
    prefix = remote.rstrip("/") + "/generations"
    names = rclone("lsf", prefix, "--dirs-only", output=True).decode().splitlines()
    result = {}
    for name in names:
        generation = name.rstrip("/")
        # A partial generation is kept for diagnosis and blocks retention.
        result[generation] = generation_manifest(remote, generation)
    return result


def discard_incomplete(args: argparse.Namespace) -> None:
    require_crypt(args.remote)
    if not GENERATION.fullmatch(args.generation):
        raise ValueError("invalid backup generation")
    args.staging_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (args.staging_root / ".lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        prefix = args.remote.rstrip("/") + "/generations"
        names = {name.rstrip("/") for name in
                 rclone("lsf", prefix, "--dirs-only", output=True).decode().splitlines()}
        if args.generation not in names:
            raise ValueError("incomplete generation is absent")
        files = set(rclone("lsf", prefix + "/" + args.generation,
                           "--files-only", output=True).decode().splitlines())
        if "complete.json" in files:
            raise ValueError("generation has a completion marker; refusing to discard it")
        # A missing marker is not enough: retain at least one independently
        # readable complete generation and its whole content-addressed pool.
        complete = []
        for name in sorted(names - {args.generation}):
            if not GENERATION.fullmatch(name):
                raise ValueError("unexpected remote generation name")
            other_files = set(rclone("lsf", prefix + "/" + name,
                                     "--files-only", output=True).decode().splitlines())
            if "complete.json" in other_files:
                complete.append(generation_manifest(args.remote, name))
        if not complete:
            raise ValueError("no other complete generation protects the Registry")
        pool = args.remote.rstrip("/") + "/pool"
        for digest in {digest for manifest in complete for digest in manifest["files"].values()}:
            if remote_hash(pool + "/" + digest) != digest:
                raise ValueError("retained backup object failed readback verification")
        rclone("purge", prefix + "/" + args.generation)
        print(json.dumps({"result": "discarded-incomplete", "generation": args.generation,
                          "complete_generations": len(complete)}))


def prune(args: argparse.Namespace) -> None:
    require_crypt(args.remote)
    if min(args.daily, args.weekly, args.monthly) < 0 or \
            max(args.daily, args.weekly, args.monthly) == 0:
        raise ValueError("retention must keep at least one generation")
    args.staging_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (args.staging_root / ".lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        generations = completed_generations(args.remote)
        if not generations:
            raise ValueError("there are no complete backup generations")
        ordered = sorted(generations, reverse=True)
        retained = {ordered[0]}
        for limit, grouping in ((args.daily, lambda stamp: stamp.date()),
                                (args.weekly, lambda stamp: stamp.isocalendar()[:2]),
                                (args.monthly, lambda stamp: (stamp.year, stamp.month))):
            buckets = set()
            for generation in ordered:
                stamp = datetime.fromtimestamp(generations[generation]["created_at"], timezone.utc)
                bucket = grouping(stamp)
                if bucket not in buckets and len(buckets) < limit:
                    buckets.add(bucket)
                    retained.add(generation)
        referenced = {digest for generation in retained
                      for digest in generations[generation]["files"].values()}
        pool = args.remote.rstrip("/") + "/pool"
        for digest in referenced:
            if remote_hash(pool + "/" + digest) != digest:
                raise ValueError("retained backup object failed readback verification")
        for generation in sorted(set(ordered) - retained):
            rclone("purge", args.remote.rstrip("/") + "/generations/" + generation)
        # Re-read the remote after deletion. Any incomplete or malformed
        # generation aborts pool collection rather than risking referenced data.
        remaining = completed_generations(args.remote)
        if set(remaining) != retained:
            raise ValueError("retained remote generation inventory changed during pruning")
        referenced = {digest for manifest in remaining.values() for digest in manifest["files"].values()}
        objects = rclone("lsf", pool, "--files-only", output=True).decode().splitlines()
        removed = 0
        for digest in objects:
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError("unexpected object in encrypted backup pool")
            if digest not in referenced:
                rclone("deletefile", pool + "/" + digest)
                removed += 1
        print(json.dumps({"result": "pruned", "retained": sorted(retained),
                          "generations_removed": len(ordered) - len(retained),
                          "objects_removed": removed}))


def status(args: argparse.Namespace) -> None:
    require_crypt(args.remote)
    generations = completed_generations(args.remote)
    if not generations:
        raise ValueError("there are no complete backup generations")
    latest = max(generations)
    manifest = generations[latest]
    age = int(time.time()) - manifest["created_at"]
    result = {"result": "fresh" if age <= args.max_age_hours * 3600 else "stale",
              "generation": latest, "sequence": manifest["sequence"],
              "age_seconds": age, "generation_count": len(generations)}
    print(json.dumps(result))
    if result["result"] != "fresh":
        raise ValueError("last verified encrypted backup is too old")


def require_crypt(remote: str) -> None:
    name = remote.split(":", 1)[0]
    if not IDENTITY.fullmatch(name) or ":" not in remote:
        raise ValueError("backup remote must be a named rclone crypt remote")
    config = rclone("config", "show", name, output=True).decode()
    if not re.search(r"^type\s*=\s*crypt\s*$", config, re.MULTILINE):
        raise ValueError("backup remote must use rclone authenticated encryption")


def remote_hash(remote_file: str) -> str:
    process = subprocess.Popen(["rclone", "cat", remote_file, "--max-duration", "15m"], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE)
    digest = hashlib.sha256()
    assert process.stdout is not None
    for block in iter(lambda: process.stdout.read(1024 * 1024), b""):
        digest.update(block)
    error = process.communicate()[1]
    if process.returncode:
        raise RuntimeError("encrypted backup readback failed: " + error.decode(errors="replace")[-500:])
    return digest.hexdigest()


def database_snapshot(source: Path, destination: Path) -> None:
    with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True, timeout=10)) as original:
        with closing(sqlite3.connect(destination, timeout=10)) as snapshot:
            original.backup(snapshot, pages=256, sleep=0.05)
            if snapshot.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                raise ValueError("SQLite backup integrity check failed")
            if snapshot.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise ValueError("SQLite backup foreign keys are inconsistent")


def validate_signed_state(validator: Path, config: Path, data: Path, key: Path) -> None:
    if not validator.is_file() or not config.is_file():
        raise ValueError("Registry validator or configuration is unavailable")
    result = subprocess.run([str(validator), "--verify-state", str(config), str(data), str(key)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300, check=False)
    if result.returncode:
        raise ValueError("Registry rejected the backup signed state: " +
                         result.stderr.decode(errors="replace")[-500:])


def create(args: argparse.Namespace) -> None:
    require_crypt(args.remote)
    os.umask(0o077)
    data, key = args.data_root.resolve(strict=True), args.signing_key.resolve(strict=True)
    if args.data_root.is_symlink() or args.signing_key.is_symlink():
        raise ValueError("Registry source paths must not be symbolic links")
    args.staging_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(args.staging_root, 0o700)
    with (args.staging_root / ".lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with tempfile.TemporaryDirectory(prefix="checkpoint-", dir=args.staging_root) as temporary:
            stage = Path(temporary)
            staged = stage / "files"
            staged.mkdir()
            head_rel = f"metadata/v1/registries/{args.registry_id}/head.toml"
            for attempt in range(3):
                head = safe_file(data, head_rel).read_bytes()
                database = staged / "data/platform.sqlite"
                database.parent.mkdir(parents=True, exist_ok=True)
                database_snapshot(safe_file(data, "platform.sqlite"), database)
                if safe_file(data, head_rel).read_bytes() == head:
                    break
                database.unlink()
            else:
                raise RuntimeError("signed head changed during three SQLite snapshots")
            sequence, files = signed_inventory(data, key, args.registry_id,
                                               head, args.recovery_public_key)
            trust_generation = tomllib.loads(head.decode()).get("trust-generation", 0)
            files |= historical_metadata(data, args.registry_id, sequence, trust_generation)
            for relative in files:
                destination = staged / "data" / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                if relative == head_rel:
                    destination.write_bytes(head)
                elif relative.startswith("objects/sha256/"):
                    source = safe_file(data, relative)
                    try:
                        os.link(source, destination)
                    except OSError as error:
                        if error.errno != errno.EXDEV:
                            raise
                        required = source.stat().st_size
                        if shutil.disk_usage(stage).free < required + 256 * 1024 * 1024:
                            raise ValueError("staging filesystem has insufficient space for an immutable object")
                        shutil.copyfile(source, destination)
                else:
                    shutil.copyfile(safe_file(data, relative), destination)
            shutil.copyfile(key, staged / "signing.raw")
            os.chmod(staged / "signing.raw", 0o600)
            staged_sequence, staged_files = signed_inventory(
                staged / "data", staged / "signing.raw", args.registry_id,
                safe_file(staged / "data", head_rel).read_bytes(), args.recovery_public_key)
            staged_files |= historical_metadata(staged / "data", args.registry_id,
                                                staged_sequence, trust_generation)
            if staged_sequence != sequence or staged_files != files:
                raise ValueError("staged checkpoint changed after the signed inventory")
            validate_signed_state(args.validator, args.registry_config,
                                  staged / "data", staged / "signing.raw")
            if any((staged / "data" / name).exists() for name in
                   ("platform.sqlite-wal", "platform.sqlite-shm", "platform.sqlite-journal")):
                raise ValueError("SQLite checkpoint left a transient journal file")
            measured = {str(path.relative_to(staged)): file_hash(path)
                        for path in staged.rglob("*") if path.is_file()}
            generation = time.strftime("%Y%m%d%H%M%S", time.gmtime()) + "-" + uuid.uuid4().hex[:12]
            manifest = {"format": 1, "generation": generation, "created_at": int(time.time()),
                        "registry_id": args.registry_id, "sequence": sequence,
                        "head_sha256": sha256(head), "files": measured}
            manifest_bytes = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
            prefix = args.remote.rstrip("/")
            rclone("mkdir", prefix + "/pool")
            present = set(rclone("lsf", prefix + "/pool", "--files-only", output=True).decode().splitlines())
            sources = {digest: staged / relative for relative, digest in measured.items()}
            for digest, source in sorted(sources.items()):
                remote_file = prefix + "/pool/" + digest
                if digest not in present:
                    rclone("copyto", str(source), remote_file)
                if remote_hash(remote_file) != digest:
                    raise ValueError("encrypted remote object failed readback verification")
            manifest_file = stage / "manifest.json"
            manifest_file.write_bytes(manifest_bytes)
            remote_generation = prefix + "/generations/" + generation
            rclone("copyto", str(manifest_file), remote_generation + "/manifest.json")
            if remote_hash(remote_generation + "/manifest.json") != sha256(manifest_bytes):
                raise ValueError("remote generation manifest failed readback verification")
            complete = stage / "complete.json"
            complete.write_text(json.dumps({"format": 1, "generation": generation,
                                             "manifest_sha256": sha256(manifest_bytes)}) + "\n")
            rclone("copyto", str(complete), remote_generation + "/complete.json")
            if remote_hash(remote_generation + "/complete.json") != file_hash(complete):
                raise ValueError("remote completion marker failed readback verification")
            print(json.dumps({"generation": generation, "sequence": sequence,
                              "objects": len(set(measured.values())), "result": "complete"}))


def restore(args: argparse.Namespace) -> None:
    require_crypt(args.remote)
    if args.data_root.exists() or args.data_root.is_symlink() or \
            args.signing_key.exists() or args.signing_key.is_symlink():
        raise ValueError("restore destinations must be absent")
    manifest = generation_manifest(args.remote, args.generation)
    if manifest["sequence"] < args.minimum_sequence:
        raise ValueError("backup generation is older than the required signed sequence")
    os.umask(0o077)
    args.data_root.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="registry-restore-", dir=args.data_root.parent) as temporary:
        stage = Path(temporary)
        for relative, digest in manifest["files"].items():
            path = Path(relative)
            if path.is_absolute() or any(part in (".", "..") for part in path.parts) or \
                    not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError("unsafe generation inventory")
            destination = stage / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            with destination.open("xb") as output:
                process = subprocess.run(["rclone", "cat", args.remote.rstrip("/") + "/pool/" + digest],
                                         stdout=output, stderr=subprocess.PIPE, timeout=900)
                if process.returncode:
                    raise RuntimeError("encrypted backup object could not be restored")
            if file_hash(destination) != digest:
                raise ValueError("restored object digest differs")
        if set(manifest["files"]) != {str(path.relative_to(stage)) for path in stage.rglob("*") if path.is_file()}:
            raise ValueError("restored inventory is incomplete")
        head_rel = f"metadata/v1/registries/{manifest['registry_id']}/head.toml"
        head = safe_file(stage / "data", head_rel).read_bytes()
        if sha256(head) != manifest["head_sha256"]:
            raise ValueError("restored signed head differs")
        sequence, expected = signed_inventory(stage / "data", stage / "signing.raw",
                                               manifest["registry_id"], head,
                                               args.recovery_public_key)
        trust_generation = tomllib.loads(head.decode()).get("trust-generation", 0)
        expected |= historical_metadata(stage / "data", manifest["registry_id"],
                                        sequence, trust_generation)
        if sequence != manifest["sequence"]:
            raise ValueError("restored signed sequence differs")
        required = {"signing.raw", "data/platform.sqlite"} | {"data/" + name for name in expected}
        present = set(manifest["files"])
        if present != required:
            raise ValueError("restored signed inventory differs: " +
                             f"missing={sorted(required - present)[:4]}, " +
                             f"extra={sorted(present - required)[:4]}")
        validate_signed_state(args.validator, args.registry_config,
                              stage / "data", stage / "signing.raw")
        with closing(sqlite3.connect((stage / "data/platform.sqlite").as_uri() + "?mode=ro", uri=True)) as database:
            if database.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                raise ValueError("restored SQLite snapshot is corrupt")
        if args.data_root.exists() or args.signing_key.exists():
            raise ValueError("restore destination appeared during validation")
        args.signing_key.parent.mkdir(parents=True, exist_ok=True)
        os.replace(stage / "signing.raw", args.signing_key)
        try:
            os.chmod(args.signing_key, 0o600)
            os.replace(stage / "data", args.data_root)
        except Exception:
            args.signing_key.unlink()
            raise
        print(json.dumps({"generation": args.generation, "sequence": sequence,
                          "result": "restored"}))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    creation = commands.add_parser("create")
    creation.add_argument("--data-root", type=Path, required=True)
    creation.add_argument("--signing-key", type=Path, required=True)
    creation.add_argument("--registry-id", required=True)
    creation.add_argument("--staging-root", type=Path, required=True)
    creation.add_argument("--remote", required=True)
    creation.add_argument("--recovery-public-key", type=Path)
    creation.add_argument("--validator", type=Path, required=True)
    creation.add_argument("--registry-config", type=Path, required=True)
    restoration = commands.add_parser("restore")
    restoration.add_argument("--data-root", type=Path, required=True)
    restoration.add_argument("--signing-key", type=Path, required=True)
    restoration.add_argument("--generation", required=True)
    restoration.add_argument("--minimum-sequence", type=int, required=True)
    restoration.add_argument("--remote", required=True)
    restoration.add_argument("--recovery-public-key", type=Path)
    restoration.add_argument("--validator", type=Path, required=True)
    restoration.add_argument("--registry-config", type=Path, required=True)
    retention = commands.add_parser("prune")
    retention.add_argument("--staging-root", type=Path, required=True)
    retention.add_argument("--remote", required=True)
    retention.add_argument("--daily", type=int, default=7)
    retention.add_argument("--weekly", type=int, default=4)
    retention.add_argument("--monthly", type=int, default=12)
    discard = commands.add_parser("discard-incomplete")
    discard.add_argument("--staging-root", type=Path, required=True)
    discard.add_argument("--remote", required=True)
    discard.add_argument("--generation", required=True)
    reporting = commands.add_parser("status")
    reporting.add_argument("--remote", required=True)
    reporting.add_argument("--max-age-hours", type=int, default=26)
    args = parser.parse_args()
    try:
        if args.command == "create":
            create(args)
        elif args.command == "restore":
            restore(args)
        elif args.command == "prune":
            prune(args)
        elif args.command == "discard-incomplete":
            discard_incomplete(args)
        else:
            status(args)
    except (OSError, ValueError, RuntimeError, sqlite3.Error, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"online backup failed: {error}\n")


if __name__ == "__main__":
    main()
