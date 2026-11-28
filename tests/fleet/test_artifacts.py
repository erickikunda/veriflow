import hashlib
import io
import os
from datetime import UTC, datetime

import pytest
from google.api_core import exceptions

from veriflow.fleet import artifacts
from veriflow.fleet.artifacts import (
    AttemptScope,
    AttemptTransfer,
    FilesystemStore,
    GcsStore,
    ObjectExists,
    ObjectMissing,
)
from veriflow.fleet.interfaces import Authority
from veriflow.fleet.schemas import ContractRejected

SCOPE = AttemptScope(
    tenant_id="tenant-a",
    scan_id="scan-000001",
    authority=Authority(
        job_id="job-00000001",
        attempt_id="att-00000001",
        owner="worker-1",
        generation=3,
        execution_epoch=1,
    ),
)
DATA = b"report bytes " * 1000


def sha(data):
    return hashlib.sha256(data).hexdigest()


def rejects(code, operation):
    with pytest.raises(ContractRejected) as caught:
        result = operation()
        if hasattr(result, "__next__"):
            list(result)
    assert caught.value.code == code
    return caught.value


class FakeBlob:
    """The google-cloud-storage calls GcsStore uses, with generation semantics."""

    def __init__(self, bucket, name, generation=None):
        self.bucket, self.name, self.pinned = bucket, name, generation
        self.generation = self.size = self.time_created = None

    def _current(self):
        found = self.bucket.objects.get(self.name)
        if found is None or (self.pinned is not None and found["generation"] != self.pinned):
            raise exceptions.NotFound("gone")
        return found

    def open(self, mode, if_generation_match, chunk_size, timeout):
        assert mode == "wb" and if_generation_match == 0
        blob = self

        class Writer(io.BytesIO):
            def __exit__(self, kind, value, trace):
                if kind is None:
                    if blob.name in blob.bucket.objects:
                        raise exceptions.PreconditionFailed("exists")
                    blob.bucket.write(blob.name, self.getvalue())
                return False

        return Writer()

    def reload(self, timeout):
        found = self._current()
        self.generation, self.size = found["generation"], len(found["data"])
        self.time_created = found["created"]

    def download_as_bytes(self, start, end, raw_download, if_generation_match, timeout, checksum):
        found = self._current()
        if found["generation"] != if_generation_match:
            raise exceptions.NotFound("generation")
        return found["data"][start : end + 1]

    def delete(self, if_generation_match, timeout):
        found = self.bucket.objects.get(self.name)
        if found is None:
            raise exceptions.NotFound("gone")
        if found["generation"] != if_generation_match:
            raise exceptions.PreconditionFailed("generation")
        del self.bucket.objects[self.name]


class FakeBucket:
    def __init__(self):
        self.objects, self.next = {}, 1000

    def write(self, name, data):
        self.next += 1
        self.objects[name] = {"data": data, "generation": self.next, "created": datetime.now(UTC)}

    def blob(self, name, generation=None):
        return FakeBlob(self, name, generation)

    def get_blob(self, name, timeout):
        if name not in self.objects:
            return None
        blob = FakeBlob(self, name)
        blob.reload(timeout)
        return blob


class FakeClient:
    def __init__(self):
        self.store = FakeBucket()

    def bucket(self, name):
        return self.store

    def list_blobs(self, bucket, prefix, max_results, timeout, start_offset=None):
        names = sorted(n for n in self.store.objects if n.startswith(prefix))
        if start_offset is not None:
            names = [n for n in names if n >= start_offset]
        return [self.store.get_blob(n, timeout) for n in names[:max_results]]


@pytest.fixture(params=["filesystem", "gcs"])
def store(request, tmp_path):
    if request.param == "filesystem":
        return FilesystemStore(tmp_path / "objects")
    client = FakeClient()
    return GcsStore("fleet-test-bucket", client_factory=lambda: client)


def key(path="report.json", root=""):
    return artifacts.scope_key(root, SCOPE, path)


def test_attempt_keys_are_scoped_and_parse_back():
    found = key("reports/summary.json", "fleet-artifacts")
    assert found == (
        "fleet-artifacts/tenants/tenant-a/scans/scan-000001/jobs/job-00000001/"
        "attempts/att-00000001/g3/reports/summary.json"
    )
    assert artifacts.parse_key("fleet-artifacts", found) == {
        "tenant_id": "tenant-a",
        "scan_id": "scan-000001",
        "job_id": "job-00000001",
        "attempt_id": "att-00000001",
        "generation": 3,
        "path": "reports/summary.json",
    }
    assert artifacts.parse_key("fleet-artifacts", "other/tenants/x") is None
    assert artifacts.parse_key("", "tenants/a/scans/b/jobs/c/attempts/d/gx/f") is None


@pytest.mark.parametrize(
    "path",
    ["../x", "a/../b", "/abs", "a//b", "a\\b", ".", "", "a/./b", "x" * 256, "name with space"],
)
def test_traversal_and_unsafe_paths_are_refused(path):
    rejects("artifact_path_invalid", lambda: key(path))


def test_stage_hashes_while_writing_and_verifies(store):
    staged = artifacts.stage(store, key(), io.BytesIO(DATA), len(DATA))
    assert (staged.sha256, staged.length) == (sha(DATA), len(DATA))
    info = artifacts.verify(store, key(), sha(DATA), len(DATA))
    assert info.version == staged.version
    assert b"".join(artifacts.verified_chunks(store, key(), info.version, sha(DATA), len(DATA)))


def test_oversized_upload_is_refused_and_leaves_no_object(store):
    rejects("artifact_too_large", lambda: artifacts.stage(store, key(), io.BytesIO(DATA), 100))
    assert store.stat(key()) is None


def test_identical_retry_returns_the_stored_object(store):
    first = artifacts.stage(store, key(), io.BytesIO(DATA), len(DATA))
    again = artifacts.stage(store, key(), io.BytesIO(DATA), len(DATA))
    assert again == first


def test_different_bytes_never_replace_an_object(store):
    artifacts.stage(store, key(), io.BytesIO(DATA), len(DATA))
    rejects(
        "artifact_exists",
        lambda: artifacts.stage(store, key(), io.BytesIO(DATA + b"x"), len(DATA) + 1),
    )
    assert artifacts.verify(store, key(), sha(DATA), len(DATA))


def test_create_is_create_only(store):
    store.create(key(), iter([b"a"]))
    with pytest.raises(ObjectExists):
        store.create(key(), iter([b"b"]))


def test_truncated_upload_fails_verification(store):
    artifacts.stage(store, key(), io.BytesIO(DATA[:-10]), len(DATA))
    rejects("artifact_invalid", lambda: artifacts.verify(store, key(), sha(DATA), len(DATA)))


def test_corrupt_bytes_fail_verification(store):
    corrupt = DATA[:-1] + b"X"
    artifacts.stage(store, key(), io.BytesIO(corrupt), len(DATA))
    rejects("artifact_invalid", lambda: artifacts.verify(store, key(), sha(DATA), len(DATA)))


def test_missing_object_fails_verification(store):
    rejects("artifact_missing", lambda: artifacts.verify(store, key(), sha(DATA), len(DATA)))


def test_replaced_object_is_never_served_as_the_accepted_version(store):
    staged = artifacts.stage(store, key(), io.BytesIO(DATA), len(DATA))
    replace(store, key(), b"other bytes")
    rejects(
        "artifact_missing",
        lambda: artifacts.verified_chunks(store, key(), staged.version, sha(DATA), len(DATA)),
    )


def test_stream_holds_back_the_last_chunk_until_the_digest_matches(store, monkeypatch):
    monkeypatch.setattr(artifacts, "CHUNK", 1000)
    staged = artifacts.stage(store, key(), io.BytesIO(DATA), len(DATA))
    stream = artifacts.verified_chunks(store, key(), staged.version, "0" * 64, len(DATA))
    received = []
    with pytest.raises(ContractRejected) as caught:
        for chunk in stream:
            received.append(chunk)
    assert caught.value.code == "artifact_invalid"
    assert sum(map(len, received)) < len(DATA)


def test_listing_is_ordered_paged_and_deletion_is_version_pinned(store):
    for name in ("b.json", "a.json", "c.json"):
        store.create(key(name), iter([name.encode()]))
    first = store.list("tenants/", None, 2)
    assert [item.key.rsplit("/", 1)[-1] for item in first] == ["a.json", "b.json"]
    rest = store.list("tenants/", first[-1].key, 2)
    assert [item.key.rsplit("/", 1)[-1] for item in rest] == ["c.json"]
    with pytest.raises(ObjectMissing):
        store.delete(rest[0].key, "999")
    store.delete(rest[0].key, rest[0].version)
    assert store.stat(rest[0].key) is None


def test_transfer_writes_only_under_its_attempt(store):
    transfer = AttemptTransfer(store, "fleet-artifacts")
    staged = transfer.put(SCOPE, "logs/run.ndjson", io.BytesIO(DATA), len(DATA))
    assert staged.key.startswith(
        "fleet-artifacts/tenants/tenant-a/scans/scan-000001/jobs/job-00000001/attempts/"
        "att-00000001/g3/"
    )
    assert transfer.verify(staged)
    assert b"".join(transfer.open(staged.key, staged.version, staged.sha256, staged.length)) == (
        DATA
    )


def test_filesystem_store_refuses_links_and_keeps_objects_read_only(tmp_path):
    store = FilesystemStore(tmp_path / "objects")
    outside = tmp_path / "outside"
    outside.mkdir()
    (tmp_path / "objects" / "tenants").symlink_to(outside)
    rejects("artifact_path_invalid", lambda: store.create(key(), iter([b"a"])))
    assert not any(outside.iterdir())
    other = FilesystemStore(tmp_path / "clean")
    info = other.create(key(), iter([b"a"]))
    assert oct(os.stat(other.root / info.key).st_mode & 0o777) == "0o400"
    assert other.list("tenants/", None, 10) == [info]


def test_oversized_manifest_is_refused_before_parsing():
    rejects("manifest_too_large", lambda: artifacts.decode_manifest(b"{" + b" " * (1 << 20)))
    rejects("manifest_invalid", lambda: artifacts.decode_manifest(b'{"schema_version": "9"}'))


@pytest.mark.parametrize(
    ("capabilities", "access", "allowed"),
    [
        ({"fleet.read"}, "report", True),
        ({"fleet.read"}, "log", True),
        ({"fleet.read"}, "source", False),
        ({"artifact.source.read"}, "source", False),
        ({"fleet.read", "artifact.source.read"}, "source", True),
        (set(), "report", False),
        ({"fleet.read"}, "other", False),
    ],
)
def test_reports_and_sources_have_separate_access(capabilities, access, allowed):
    assert artifacts.can_read(capabilities, access) is allowed


def test_downloads_are_sandboxed_attachments_with_safe_names():
    headers = artifacts.serving_headers(
        "scan-000001", 'reports/x"; evil=1<script>.html', "text/html", 10
    )
    assert headers["Content-Disposition"] == (
        'attachment; filename="scan-000001-x_evil_1_script_.html"'
    )
    assert headers["Content-Type"] == "text/html"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Content-Security-Policy"].startswith("sandbox")
    assert headers["Cache-Control"] == "private, no-store"


def replace(store, name, data):
    """Replace an object behind the store's back, as a mutable bucket or operator could."""
    if isinstance(store, FilesystemStore):
        path = store.root / name
        path.chmod(0o600)
        temporary = path.with_name("swap")
        temporary.write_bytes(data)
        os.replace(temporary, path)
    else:
        store._client.store.write(name, data)
