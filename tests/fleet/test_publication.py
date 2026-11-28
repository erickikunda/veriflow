import hashlib
import io

import pytest

from veriflow.fleet import publication
from veriflow.fleet.artifacts import AttemptScope, AttemptTransfer, FilesystemStore, scope_key
from veriflow.fleet.config import ArtifactBackend
from veriflow.fleet.interfaces import Authority
from veriflow.fleet.publication import ArtifactAccess, Publisher, VerifiedObject

from .test_queue import Fleet, after_backoff, authority, expire, manifest, rejects, together

pytestmark = pytest.mark.postgres
ARCHIVE = b"PK\x03\x04 synthetic archive bytes " * 64
RECEIPT = b'{"kind": "git", "state": "acquired"}'
REPORT = b'{"candidates": []}'
ROOT = "fleet-artifacts"


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Setup:
    def __init__(self, db, tmp_path):
        self.fleet = Fleet(db)
        self.store = FilesystemStore(tmp_path / "objects")
        self.service = self.fleet.service()
        self.service.artifact_root = ROOT
        self.transfer = AttemptTransfer(self.store, ROOT)
        self.publisher = Publisher(self.service, self.store, ROOT)
        self.access = ArtifactAccess(self.fleet.bind, self.store, self.fleet.clock)
        self.directory = str(tmp_path / "objects")

    def backend(self, cleanup="report_only"):
        return ArtifactBackend(
            kind="filesystem", directory=self.directory, prefix=ROOT, orphan_cleanup=cleanup
        )

    def upload(self, claim, files):
        scope = AttemptScope.from_claim(claim)
        for path, data in files.items():
            self.transfer.put(scope, path, io.BytesIO(data), len(data))
        return scope

    def acquisition(self, claim, archive=ARCHIVE, receipt=RECEIPT):
        document = manifest(claim)
        document["input"] = {"kind": "git", "sha256": sha(archive), "revision": "b" * 40}
        document["files"][0] |= {"sha256": sha(archive), "length": len(archive)}
        document["files"][1] |= {"sha256": sha(receipt), "length": len(receipt)}
        return document

    def report(self, claim, data=REPORT):
        document = manifest(claim)
        document["input"] = {"kind": "git", "sha256": sha(ARCHIVE), "revision": "b" * 40}
        document["files"][0] |= {"sha256": sha(data), "length": len(data)}
        return document

    def acquired(self, tenant="tenant-a"):
        """An acquisition published from real uploads; returns the scan job's claim."""
        self.fleet.scan(tenant)
        claim = self.service.claim("worker-1", [], ["standard"])
        scope = self.upload(claim, {"source.zip": ARCHIVE, "receipt.json": RECEIPT})
        self.publisher.publish(scope, self.acquisition(claim))
        return self.service.claim("worker-2", [], ["standard"])

    def count(self, table):
        return self.fleet.query(f"SELECT count(*) FROM fleet.{table}")[0][0]


@pytest.fixture
def setup(fleet_db, tmp_path):
    return Setup(fleet_db, tmp_path)


def test_publication_registers_verified_objects_and_the_scan_input(setup):
    scan_claim = setup.acquired()
    rows = setup.fleet.query("SELECT * FROM fleet.artifacts ORDER BY path")
    assert [(r.path, r.access, r.length) for r in rows] == [
        ("receipt.json", "report", len(RECEIPT)),
        ("source.zip", "source", len(ARCHIVE)),
    ]
    assert all(r.object_key.startswith(f"{ROOT}/tenants/tenant-a/") for r in rows)
    archive = next(r for r in rows if r.path == "source.zip")
    assert scan_claim.input.archive.artifact_id == archive.artifact_id
    assert scan_claim.input.archive.sha256 == sha(ARCHIVE)
    projection = setup.fleet.query("SELECT * FROM fleet.result_projections")[0]
    assert projection.stage == "acquire"
    assert projection.files == {"report": 1, "source": 1, "log": 0}
    assert projection.total_bytes == len(ARCHIVE) + len(RECEIPT)


def test_scan_result_projects_coverage(setup):
    claim = setup.acquired()
    scope = setup.upload(claim, {"report.json": REPORT})
    setup.publisher.publish(scope, setup.report(claim))
    projection = setup.fleet.query(
        "SELECT * FROM fleet.result_projections WHERE stage = 'repository_scan'"
    )[0]
    expected = len(setup.fleet.scan_row(claim.job.scan_id).expected_profiles)
    assert projection.expected_profiles == expected == 24
    assert projection.coverage == {
        "completed": expected,
        "failed": 0,
        "skipped": 0,
        "unsupported": 0,
    }


@pytest.mark.parametrize(
    ("uploaded", "code"),
    [
        ({"source.zip": ARCHIVE[:-5], "receipt.json": RECEIPT}, "artifact_invalid"),
        ({"source.zip": ARCHIVE[:-1] + b"X", "receipt.json": RECEIPT}, "artifact_invalid"),
        ({"source.zip": ARCHIVE}, "artifact_missing"),
    ],
    ids=["truncated", "corrupt", "missing"],
)
def test_bad_objects_publish_nothing(setup, uploaded, code):
    _, job_id = setup.fleet.scan()
    claim = setup.service.claim("worker-1", [], ["standard"])
    scope = setup.upload(claim, uploaded)
    rejects(code, lambda: setup.publisher.publish(scope, setup.acquisition(claim)))
    assert setup.fleet.job(job_id).state == "running"
    assert (setup.count("results"), setup.count("artifacts")) == (0, 0)


def test_crash_after_upload_before_commit_then_retry_publishes_once(setup, monkeypatch):
    setup.fleet.scan()
    claim = setup.service.claim("worker-1", [], ["standard"])
    files = {"source.zip": ARCHIVE, "receipt.json": RECEIPT}
    scope = setup.upload(claim, files)
    real = setup.service.complete

    def crash(*args):
        raise RuntimeError("process killed before the database commit")

    monkeypatch.setattr(setup.service, "complete", crash)
    with pytest.raises(RuntimeError):
        setup.publisher.publish(scope, setup.acquisition(claim))
    assert setup.count("results") == 0
    monkeypatch.setattr(setup.service, "complete", real)
    # The restarted worker uploads again: identical bytes are accepted, not duplicated.
    setup.upload(claim, files)
    assert setup.publisher.publish(scope, setup.acquisition(claim)).already_accepted is False
    assert (setup.count("results"), setup.count("artifacts")) == (1, 2)


def test_lost_response_after_commit_returns_the_accepted_result(setup):
    setup.fleet.scan()
    claim = setup.service.claim("worker-1", [], ["standard"])
    scope = setup.upload(claim, {"source.zip": ARCHIVE, "receipt.json": RECEIPT})
    first = setup.publisher.publish(scope, setup.acquisition(claim))
    expire(setup.fleet)  # the retry arrives after the lease would have expired
    again = setup.publisher.publish(scope, setup.acquisition(claim))
    assert again.already_accepted and again.result_id == first.result_id
    assert (setup.count("results"), setup.count("artifacts")) == (1, 2)
    assert setup.count("jobs") == 2  # one dependent scan job


def test_stale_worker_upload_stays_unreferenced_and_becomes_an_orphan(setup):
    setup.fleet.scan()
    old = setup.service.claim("worker-1", [], ["standard"])
    expire(setup.fleet)
    setup.service.reconcile()
    after_backoff(setup.fleet)
    new = setup.service.claim("worker-2", [], ["standard"])
    stale = setup.upload(old, {"source.zip": ARCHIVE, "receipt.json": RECEIPT})
    rejects("lost_authority", lambda: setup.publisher.publish(stale, setup.acquisition(old)))
    fresh = setup.upload(new, {"source.zip": ARCHIVE, "receipt.json": RECEIPT})
    setup.publisher.publish(fresh, setup.acquisition(new))
    stale_keys = {scope_key(ROOT, stale, p) for p in ("source.zip", "receipt.json")}
    assert not setup.fleet.query(
        "SELECT 1 FROM fleet.artifacts WHERE object_key = ANY(:k)", k=list(stale_keys)
    )

    report = publication.orphan_report(
        setup.fleet.bind, setup.store, setup.backend(), clock=setup.fleet.clock
    )
    assert report["dry_run"] and report["counts"]["within_grace"] == 2
    setup.fleet.clock.offset_seconds += 86_400 + 1
    report = publication.orphan_report(
        setup.fleet.bind, setup.store, setup.backend(), clock=setup.fleet.clock
    )
    assert {item["key"] for item in report["objects"]} == stale_keys
    assert report["counts"]["referenced"] == 2
    with pytest.raises(Exception, match="Orphan deletion is disabled"):
        publication.orphan_report(
            setup.fleet.bind, setup.store, setup.backend(), apply=True, clock=setup.fleet.clock
        )
    deleted = publication.orphan_report(
        setup.fleet.bind,
        setup.store,
        setup.backend("delete"),
        apply=True,
        clock=setup.fleet.clock,
    )
    assert deleted["counts"]["deleted"] == 2
    assert all(setup.store.stat(k) is None for k in stale_keys)
    assert setup.count("artifacts") == 2  # accepted objects untouched
    assert publication.accepted_report(setup.fleet.bind, setup.store)["problems"] == []


def test_orphan_cleanup_never_touches_live_or_unknown_attempts(setup):
    setup.fleet.scan()
    live = setup.service.claim("worker-1", [], ["standard"])
    setup.upload(live, {"source.zip": ARCHIVE})
    unknown = AttemptScope(
        tenant_id="tenant-a",
        scan_id="scan-unknown-01",
        authority=Authority(
            job_id="job-unknown-01",
            attempt_id="att-unknown-01",
            owner="w",
            generation=1,
            execution_epoch=1,
        ),
    )
    setup.transfer.put(unknown, "x.json", io.BytesIO(b"{}"), 2)
    setup.store.create(f"{ROOT}/tenants/stray.json", iter([b"{}"]))
    setup.fleet.clock.offset_seconds += 30 * 86_400
    report = publication.orphan_report(
        setup.fleet.bind, setup.store, setup.backend("delete"), apply=True, clock=setup.fleet.clock
    )
    counts = report["counts"]
    assert (counts["in_progress"], counts["unknown_attempt"], counts["unrecognized"]) == (1, 1, 1)
    assert counts["deleted"] == 0
    assert len(setup.store.list(ROOT, None, 10)) == 3


def test_forged_object_keys_are_refused(setup):
    setup.fleet.scan()
    claim = setup.service.claim("worker-1", [], ["standard"])
    document = setup.acquisition(claim)
    other = AttemptScope.from_claim(claim)
    forged = [
        VerifiedObject(
            f["path"],
            scope_key(ROOT, other, f["path"]).replace("tenant-a", "tenant-b"),
            "1",
            f["sha256"],
            f["length"],
        )
        for f in document["files"]
    ]
    rejects("artifact_invalid", lambda: setup.service.complete(authority(claim), document, forged))
    rejects("artifact_missing", lambda: setup.service.complete(authority(claim), document, []))
    assert setup.count("results") == 0


def test_input_grant_streams_only_the_named_input_to_the_live_attempt(setup):
    scan_claim = setup.acquired()
    grant = setup.access.grant(authority(scan_claim), scan_claim.input.archive.artifact_id)
    assert grant.transport == "service_stream" and grant.artifact.sha256 == sha(ARCHIVE)
    chunks = setup.access.grant_content(authority(scan_claim), grant.grant_id)
    assert b"".join(chunks) == ARCHIVE

    other_claim = setup.acquired("tenant-b")
    rejects(
        "not_found",
        lambda: setup.access.grant(authority(scan_claim), other_claim.input.archive.artifact_id),
    )
    rejects("not_found", lambda: setup.access.grant_content(authority(other_claim), grant.grant_id))
    expire(setup.fleet)
    rejects(
        "grant_expired", lambda: setup.access.grant_content(authority(scan_claim), grant.grant_id)
    )
    rejects(
        "lost_authority",
        lambda: setup.access.grant(authority(scan_claim), scan_claim.input.archive.artifact_id),
    )


def test_downloads_are_tenant_scoped_and_source_needs_source_access(setup):
    scan_claim = setup.acquired()
    rows = {r.path: r for r in setup.fleet.query("SELECT * FROM fleet.artifacts")}
    receipt, source = rows["receipt.json"].artifact_id, rows["source.zip"].artifact_id
    headers, chunks = setup.access.download("tenant-a", {"fleet.read"}, receipt)
    assert b"".join(chunks) == RECEIPT
    assert headers["Content-Disposition"].startswith("attachment;")
    rejects("forbidden", lambda: setup.access.download("tenant-a", {"fleet.read"}, source))
    both = {"fleet.read", "artifact.source.read"}
    assert b"".join(setup.access.download("tenant-a", both, source)[1]) == ARCHIVE
    rejects("not_found", lambda: setup.access.download("tenant-b", both, source))
    assert scan_claim.input.receipt.artifact_id == receipt


def test_replaced_accepted_object_is_detected_not_served(setup):
    setup.acquired()
    row = setup.fleet.query("SELECT * FROM fleet.artifacts WHERE path = 'receipt.json'")[0]
    path = setup.store.root / row.object_key
    path.chmod(0o600)
    swap = path.with_name("swap")
    swap.write_bytes(b'{"kind": "other"}')
    swap.replace(path)
    rejects(
        "artifact_missing",
        lambda: b"".join(setup.access.download("tenant-a", {"fleet.read"}, row.artifact_id)[1]),
    )
    assert publication.accepted_report(setup.fleet.bind, setup.store)["problems"] == [
        {"artifact_id": row.artifact_id, "state": "replaced"}
    ]


def test_concurrent_identical_publications_accept_one_result(setup):
    for _ in range(5):
        setup.fleet.scan()
    claims = [setup.service.claim("worker-1", [], ["standard"]) for _ in range(5)]
    for claim in claims:
        scope = setup.upload(claim, {"source.zip": ARCHIVE, "receipt.json": RECEIPT})
        document = setup.acquisition(claim)
        results = together(*[lambda s=scope, d=document: setup.publisher.publish(s, d)] * 2)
        assert sorted(r.already_accepted for r in results) == [False, True]
        assert results[0].result_id == results[1].result_id
    assert (setup.count("results"), setup.count("artifacts")) == (5, 10)
