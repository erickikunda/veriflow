import threading
from uuid import uuid4

import pytest
from conftest import row

from veriflow import indexing
from veriflow.artifacts import ArtifactStore
from veriflow.domain import VeriFlowError
from veriflow.evidence import source_evidence
from veriflow.indexing import verification_scope, verified_source
from veriflow.intake import process, submit


@pytest.fixture
def run_id(store, archive, manifest):
    batch = submit(store, manifest([row(archive)]), archive.parent, str(uuid4()))
    return process(store, ArtifactStore(store.root), batch)["items"][0]["run_id"]


@pytest.fixture
def verifies(monkeypatch):
    calls = []
    original = ArtifactStore.verify

    def counting(self, snapshot_id):
        calls.append(snapshot_id)
        return original(self, snapshot_id)

    monkeypatch.setattr(ArtifactStore, "verify", counting)
    return calls


def tamper(store, run_id, path, text):
    _, _, tree = verified_source(store, run_id)
    target = tree / path
    target.chmod(0o600)
    target.write_text(text)


def test_without_scope_every_call_verifies(store, run_id, verifies):
    for _ in range(3):
        verified_source(store, run_id)
    assert len(verifies) == 3


def test_scope_verifies_on_first_use_and_on_exit(store, run_id, verifies):
    with verification_scope():
        for _ in range(5):
            verified_source(store, run_id)
        assert len(verifies) == 1
    assert len(verifies) == 2


def test_nested_scope_uses_the_outer_one(store, run_id, verifies):
    with verification_scope():
        verified_source(store, run_id)
        with verification_scope():
            verified_source(store, run_id)
        assert len(verifies) == 1
    assert len(verifies) == 2


def test_unused_scope_verifies_nothing(verifies):
    with verification_scope():
        pass
    assert verifies == []


def test_change_to_an_unread_file_fails_at_exit(store, run_id):
    with pytest.raises(VeriFlowError):
        with verification_scope():
            verified_source(store, run_id)
            tamper(store, run_id, "project/README.md", "changed\n")


def test_change_to_a_read_file_fails_at_once(store, run_id):
    with verification_scope():
        verified_source(store, run_id)
        tamper(store, run_id, "project/app.py", "def greet(name):\n    return 1\n")
        with pytest.raises(VeriFlowError, match="Evidence source changed"):
            source_evidence(store, run_id, "project/app.py", 1, 2)
        tamper(store, run_id, "project/app.py", "def greet(name):\n    return name\n")


def test_error_inside_scope_skips_the_exit_check(store, run_id, verifies):
    with pytest.raises(RuntimeError):
        with verification_scope():
            verified_source(store, run_id)
            raise RuntimeError("stage failed")
    assert len(verifies) == 1
    assert indexing._scope.get() is None


def test_database_manifest_is_still_compared_on_every_call(store, run_id, monkeypatch):
    with verification_scope():
        verified_source(store, run_id)
        run, snapshot = indexing.snapshot_for_run(store, run_id)
        changed = type(snapshot)(**{"id": snapshot.id, "manifest": {}})
        monkeypatch.setattr(indexing, "snapshot_for_run", lambda store, run_id: (run, changed))
        with pytest.raises(VeriFlowError, match="differs from its admitted database record"):
            verified_source(store, run_id)
        monkeypatch.undo()


def test_scope_does_not_pass_to_new_threads(store, run_id, verifies):
    with verification_scope():
        verified_source(store, run_id)
        worker = threading.Thread(target=verified_source, args=(store, run_id))
        worker.start()
        worker.join()
        assert len(verifies) == 2
