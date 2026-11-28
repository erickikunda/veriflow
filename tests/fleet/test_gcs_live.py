"""Live adapter check against an authorized test bucket; skipped without one."""

import hashlib
import io
import os
import uuid

import pytest

from veriflow.fleet import artifacts
from veriflow.fleet.artifacts import GcsStore, ObjectExists

BUCKET_ENV = "VERIFLOW_FLEET_GCS_TEST_BUCKET"
pytestmark = pytest.mark.skipif(
    not os.environ.get(BUCKET_ENV), reason=f"set {BUCKET_ENV} and Application Default Credentials"
)


def test_live_bucket_is_create_only_version_pinned_and_verified():
    store = GcsStore(os.environ[BUCKET_ENV])
    prefix = f"veriflow-fleet-test/{uuid.uuid4().hex}/tenants/"
    key = prefix + "a/scans/b/jobs/c/attempts/d/g1/report.json"
    data = os.urandom(3 * artifacts.CHUNK + 17)
    try:
        staged = artifacts.stage(store, key, io.BytesIO(data), len(data))
        assert staged.sha256 == hashlib.sha256(data).hexdigest()
        assert artifacts.stage(store, key, io.BytesIO(data), len(data)) == staged
        with pytest.raises(ObjectExists):
            store.create(key, iter([b"other"]))
        info = artifacts.verify(store, key, staged.sha256, staged.length)
        assert b"".join(store.read(key, info.version)) == data
        assert [item.key for item in store.list(prefix, None, 10)] == [key]
    finally:
        for item in store.list(prefix, None, 100):
            store.delete(item.key, item.version)
    assert store.stat(key) is None
