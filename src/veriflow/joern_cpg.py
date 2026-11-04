"""One prepared source copy and CPG per snapshot, language and frontend, shared by profiles."""

import hashlib
import json
import os
import re
import shutil
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from veriflow.bundles import canonical
from veriflow.domain import VeriFlowError
from veriflow.intake import now

# Bump when the directory layout or the key changes, so no older CPG is reused by mistake.
LAYOUT = "3"
KEY = re.compile(r"[0-9a-f]{64}")


def tool_fingerprint(home, rust_toolchain=None):
    """Name, size and mtime of the Joern launchers, lib and frontends, the Rust toolchain and the
    JDK, so a changed installation builds again.

    This detects a replaced or patched installation; it is not a cryptographic identity.
    """
    entries = []

    def add(root, recursive=True):
        if not root.is_dir():
            return
        for path in sorted(root.rglob("*") if recursive else root.iterdir()):
            if path.is_file() and not path.is_symlink():
                info = path.stat()
                name = f"{root.name}/{path.relative_to(root).as_posix()}"
                entries.append([name, info.st_size, info.st_mtime_ns])

    add(home, recursive=False)
    for part in ("lib", "frontends"):
        add(home / part)
    if rust_toolchain is not None:
        add(rust_toolchain / "bin")
    java_home = os.environ.get("JAVA_HOME")
    java = Path(java_home) / "bin" / "java" if java_home else shutil.which("java")
    if java and Path(java).exists():
        release = Path(java).resolve().parent.parent / "release"
        entries.append(
            ["jdk", str(Path(java).resolve()), release.read_text() if release.is_file() else None]
        )
    return hashlib.sha256(canonical(entries)).hexdigest()


def cpg_key(version, language, frontend, repair_identity, snapshot_id, prepared, cargo, tools=None):
    """Everything the frontend reads; the query, profile and heap are not part of it."""
    return hashlib.sha256(
        canonical(
            {
                "layout": LAYOUT,
                "joern_version": version,
                "tool_fingerprint": tools,
                "language": language,
                "frontend": frontend,
                "repair_identity": repair_identity,
                "snapshot_id": snapshot_id,
                "files": sorted([record.path, record.sha256] for record in prepared),
                "cargo_manifest_sha256": None
                if cargo is None
                else hashlib.sha256(cargo).hexdigest(),
            }
        )
    ).hexdigest()


def file_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


@dataclass(frozen=True)
class SharedCpg:
    key: str
    root: Path

    @property
    def source(self):
        return self.root / "source"

    @property
    def cpg(self):
        return self.root / "cpg.bin"

    @property
    def metadata(self):
        return self.root / "cpg.json"


def location(store, key):
    return SharedCpg(key, store.root / "scans" / "cpg" / key)


def source_for(scans, key):
    """The shared source copy of key under this scans directory; the path is never recorded."""
    if not isinstance(key, str) or not KEY.fullmatch(key):
        raise VeriFlowError("unexpected_source_root")
    return scans / "cpg" / key / "source"


def published_keys(session):
    """Keys that some attempt recorded as published, built there or reused."""
    from sqlalchemy import select

    from veriflow.persistence import ScanAttempt

    keys = set()
    for report in session.scalars(select(ScanAttempt.report)):
        shared = (report.get("prepared_input") or {}).get("shared_cpg") or {}
        if shared.get("cpg_sha256"):
            keys.add(shared.get("key"))
    return keys


@contextmanager
def building(store, shared):
    """Held while an attempt builds or checks a shared copy; another worker then builds privately.

    It matters when the worker lock is paused during prepare: without it a second worker could
    clear an unpublished build that is still running. The lock file lives outside scans/.
    """
    import fcntl

    locks = store.root / "locks"
    locks.mkdir(mode=0o700, exist_ok=True)
    with (locks / f"cpg-{shared.key}.lock").open("a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise VeriFlowError("Shared CPG is being built by another worker") from exc
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def open_shared(store, shared):
    """True when a published CPG exists; otherwise clear any unpublished build and start one.

    The caller holds exclusive_worker, so no other process builds or reads this key meanwhile.
    """
    parent = shared.root.parent
    if parent.is_symlink() or shared.root.is_symlink():
        raise VeriFlowError("Shared CPG directory cannot be a symbolic link")
    if shared.metadata.is_file():
        return True
    if shared.root.exists():
        # Earlier attempts read this source in their evidence gate; never delete it under them.
        with store.transaction() as session:
            if shared.key in published_keys(session):
                raise VeriFlowError("Shared CPG metadata is missing but attempts refer to it")
        # No metadata and no reference: the build that made this directory did not finish.
        shutil.rmtree(shared.root)
    shared.root.mkdir(parents=True, mode=0o700)
    return False


def publish(shared, attempt_id):
    """Record the finished CPG; written last, so a crash before this leaves nothing reusable."""
    if shared.cpg.is_symlink() or not shared.cpg.is_file():
        raise VeriFlowError("Joern prepare produced no CPG")
    doc = {
        "schema_version": "1",
        "layout": LAYOUT,
        "key": shared.key,
        "cpg_sha256": file_sha256(shared.cpg),
        "built_by_attempt": attempt_id,
        "created_at": now(),
    }
    partial = shared.root / "cpg.json.partial"
    partial.write_text(json.dumps(doc, sort_keys=True))
    os.replace(partial, shared.metadata)
    return doc


def check(shared, prepared, cargo):
    """The published record, after the CPG digest and every prepared file still match it."""
    try:
        if shared.metadata.is_symlink() or shared.cpg.is_symlink():
            raise ValueError()
        doc = json.loads(shared.metadata.read_text())
        if doc.get("layout") != LAYOUT or doc.get("key") != shared.key:
            raise ValueError()
        if file_sha256(shared.cpg) != doc["cpg_sha256"]:
            raise ValueError()
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise VeriFlowError("Shared CPG integrity changed") from None
    for record in prepared:
        path = shared.source / record.path
        if path.is_symlink() or not path.is_file() or file_sha256(path) != record.sha256:
            raise VeriFlowError("Prepared source changed")
    if cargo is not None and (shared.source / "Cargo.toml").read_bytes() != cargo:
        raise VeriFlowError("Prepared Cargo metadata changed")
    return doc


def heap_flag(heap_mb):
    """The JVM -Xmx value; whole gigabytes keep the historical "2g" spelling."""
    return f"{heap_mb // 1024}g" if heap_mb % 1024 == 0 else f"{heap_mb}m"
