import hashlib
import json
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from sqlalchemy import text

from veriflow.fleet import persistence
from veriflow.fleet.artifacts import attempt_key
from veriflow.fleet.config import QueueSettings
from veriflow.fleet.interfaces import Authority
from veriflow.fleet.publication import VerifiedObject
from veriflow.fleet.queue import DatabaseClock, QueueService
from veriflow.fleet.schemas import ContractRejected

pytestmark = pytest.mark.postgres
ROOT = Path(__file__).parents[2]
POLICY = json.loads((ROOT / "examples/fleet-policy-discovery-only.json").read_text())
D = "c" * 64
ARCHIVE_SHA = "a" * 64
ACQUIRE = {
    "kind": "acquisition",
    "source": {"integration_id": "integration-git", "kind": "git", "locator": "org/repo"},
    "max_archive_bytes": 1 << 30,
}


class Fleet:
    """A migrated database, the runtime engine, a shared clock and seeded tenants."""

    def __init__(self, db, **settings):
        migrator = db.engine(db.migrator)
        persistence.migrate(migrator)
        persistence.grant_runtime(migrator, db.runtime)
        self.db = db
        self.bind = db.engine(db.runtime)
        self.clock = DatabaseClock()
        self.settings = QueueSettings(**settings)
        self.rows = {}
        for tenant in ("tenant-a", "tenant-b"):
            self.seed_tenant(tenant)

    def service(self, **settings):
        return QueueService(self.bind, self.settings.model_copy(update=settings), self.clock)

    def seed_tenant(self, tenant):
        with self.bind.begin() as c:
            c.execute(text("INSERT INTO fleet.tenants (tenant_id) VALUES (:t)"), {"t": tenant})
            c.execute(
                text(
                    "INSERT INTO fleet.policies (policy_id, tenant_id, name, created_by) "
                    "VALUES (:p, :t, 'p', 'admin')"
                ),
                {"p": f"pol-{tenant}", "t": tenant},
            )
            c.execute(
                text(
                    "INSERT INTO fleet.policy_drafts (draft_id, tenant_id, policy_id, revision, "
                    "settings, author) VALUES (:d, :t, :p, 1, CAST(:s AS jsonb), 'admin')"
                ),
                {
                    "d": f"draft-{tenant}",
                    "t": tenant,
                    "p": f"pol-{tenant}",
                    "s": json.dumps(POLICY),
                },
            )
            c.execute(
                text(
                    "INSERT INTO fleet.policy_versions (tenant_id, policy_id, version, settings, "
                    "policy_digest, template_id, template_version, source_draft_id, "
                    "source_draft_revision, published_by) VALUES (:t, :p, 1, CAST(:s AS jsonb), "
                    ":d, 'repository-scan-v1', 1, :draft, 1, 'admin')"
                ),
                {
                    "t": tenant,
                    "p": f"pol-{tenant}",
                    "s": json.dumps(POLICY),
                    "d": D,
                    "draft": f"draft-{tenant}",
                },
            )
            c.execute(
                text(
                    "INSERT INTO fleet.submissions (submission_id, tenant_id, principal, "
                    "idempotency_key, payload_digest, policy_id, policy_version, policy_digest, "
                    "admitted, rejected, status) VALUES (:s, :t, 'operator', :s, :d, :p, 1, :d, "
                    "0, 0, 'accepted')"
                ),
                {"s": f"sub-{tenant}", "t": tenant, "d": D, "p": f"pol-{tenant}"},
            )
        self.rows[tenant] = 0

    def scan(self, tenant="tenant-a", priority=50, capabilities=(), input_document=ACQUIRE):
        self.rows[tenant] += 1
        row = self.rows[tenant]
        with self.bind.begin() as c:
            c.execute(
                text(
                    "INSERT INTO fleet.submission_items (submission_id, row_number, tenant_id, "
                    "repository_id, outcome, source_request) VALUES (:s, :r, :t, 'repo', "
                    "'admitted', '{}')"
                ),
                {"s": f"sub-{tenant}", "r": row, "t": tenant},
            )
        return self.service().create_scan(
            tenant,
            f"sub-{tenant}",
            row,
            f"repo-{row}",
            f"pol-{tenant}",
            1,
            D,
            POLICY,
            input_document,
            "operator",
            priority=priority,
            required_capabilities=capabilities,
        )

    def query(self, sql, **params):
        with self.bind.connect() as c:
            return c.execute(text(sql), params).all()

    def job(self, job_id):
        return self.query("SELECT * FROM fleet.jobs WHERE job_id = :j", j=job_id)[0]

    def scan_row(self, scan_id):
        return self.query("SELECT * FROM fleet.scans WHERE scan_id = :s", s=scan_id)[0]


@pytest.fixture
def fleet(fleet_db):
    return Fleet(fleet_db)


def authority(claim):
    return Authority(
        job_id=claim.job.job_id,
        attempt_id=claim.attempt.attempt_id,
        owner=claim.attempt.owner,
        generation=claim.attempt.generation,
        execution_epoch=claim.attempt.execution_epoch,
    )


def manifest(claim, stage=None, **changes):
    stage = stage or claim.job.stage
    if stage == "acquire":
        files = [
            {
                "path": "source.zip",
                "sha256": ARCHIVE_SHA,
                "length": 10,
                "media_type": "application/zip",
                "access": "source",
            },
            {
                "path": "receipt.json",
                "sha256": "e" * 64,
                "length": 5,
                "media_type": "application/json",
                "access": "report",
            },
        ]
        expected, coverage = [], []
    else:
        files = [
            {
                "path": "report.json",
                "sha256": "f" * 64,
                "length": 5,
                "media_type": "application/json",
                "access": "report",
            }
        ]
        expected = QueueService.expected_profiles(POLICY)
        coverage = [{"profile_id": item, "outcome": "completed"} for item in expected]
    document = {
        "tenant_id": claim.job.tenant_id,
        "scan_id": claim.job.scan_id,
        "job_id": claim.job.job_id,
        "attempt_id": claim.attempt.attempt_id,
        "generation": claim.attempt.generation,
        "execution_epoch": claim.attempt.execution_epoch,
        "input": {"kind": "git", "sha256": ARCHIVE_SHA, "revision": "b" * 40},
        "policy_digest": claim.policy_digest,
        "tool_identity": "d" * 64,
        "local_ids": {},
        "files": files,
        "expected_profiles": expected,
        "coverage": coverage,
    }
    return document | changes


def complete(service, claim, document):
    """Publish as the publisher does, with each file treated as a verified object."""
    files = document["files"] if isinstance(document, dict) else document.files
    objects = [
        VerifiedObject(
            path=item["path"],
            object_key=attempt_key(
                "",
                claim.job.tenant_id,
                claim.job.scan_id,
                claim.job.job_id,
                claim.attempt.attempt_id,
                claim.attempt.generation,
                item["path"],
            ),
            version="1",
            sha256=item["sha256"],
            length=item["length"],
        )
        for item in files
    ]
    return service.complete(authority(claim), document, objects)


def rejects(code, operation):
    with pytest.raises(ContractRejected) as caught:
        operation()
    assert caught.value.code == code
    return caught.value


def expire(fleet):
    fleet.clock.offset_seconds += fleet.settings.lease_seconds + 1


def after_backoff(fleet):
    fleet.clock.offset_seconds += fleet.settings.backoff_max_seconds + 1


def together(*functions):
    """Run functions on threads released by one barrier; returns results or exceptions."""
    barrier, results = threading.Barrier(len(functions)), [None] * len(functions)

    def run(index, function):
        barrier.wait()
        try:
            results[index] = function()
        except Exception as exc:
            results[index] = exc

    threads = [threading.Thread(target=run, args=item) for item in enumerate(functions)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return results


# Claims and leases


def test_claim_hands_out_a_validated_claim_and_204_when_empty(fleet):
    service = fleet.service()
    assert service.claim("worker-1", [], ["standard"]) is None
    scan_id, job_id = fleet.scan()
    claim = service.claim("worker-1", [], ["standard"])
    assert (claim.job.job_id, claim.job.stage, claim.input.kind) == (
        job_id,
        "acquire",
        "acquisition",
    )
    assert claim.attempt.generation == 1 and claim.attempt.attempt_number == 1
    assert claim.policy_settings.model_dump(mode="json") == POLICY
    assert fleet.job(job_id).state == "running"
    assert service.claim("worker-2", [], ["standard"]) is None
    assert service.claim("worker-2", [], ["large"]) is None


def test_two_workers_never_own_one_job(fleet):
    for _ in range(10):
        fleet.scan()
        results = together(
            lambda: fleet.service().claim("worker-1", [], ["standard"]),
            lambda: fleet.service().claim("worker-2", [], ["standard"]),
        )
        claimed = [r for r in results if r is not None]
        assert len(claimed) == 1, results
        assert not isinstance(claimed[0], Exception)


def test_concurrent_claims_take_each_job_exactly_once(fleet_db):
    fleet = Fleet(fleet_db, max_active_per_pool=100, max_active_per_tenant=100)
    jobs = {fleet.scan()[1] for _ in range(12)}

    def drain(owner):
        taken = []
        while (claim := fleet.service().claim(owner, [], ["standard"])) is not None:
            taken.append(claim.job.job_id)
        return taken

    results = together(*(lambda o=f"worker-{n}": drain(o) for n in range(4)))
    taken = [job for result in results for job in result]
    assert sorted(taken) == sorted(jobs)
    rows = fleet.query("SELECT job_id, count(*) FROM fleet.attempts GROUP BY job_id")
    assert all(count == 1 for _, count in rows)


def test_heartbeat_extends_a_live_lease_only(fleet):
    service = fleet.service()
    fleet.scan()
    claim = service.claim("worker-1", [], ["standard"])
    first = service.heartbeat(authority(claim))
    assert first.cancel_requested is False
    fleet.clock.offset_seconds += fleet.settings.lease_seconds - 5
    second = service.heartbeat(authority(claim))
    assert second.lease_expires_at > first.lease_expires_at
    expire(fleet)
    # An expired owner cannot renew itself, even before reconciliation runs.
    rejects("lost_authority", lambda: service.heartbeat(authority(claim)))
    wrong = authority(claim)
    for change in ({"owner": "worker-2"}, {"generation": 2}, {"execution_epoch": 2}):
        fleet.clock.offset_seconds = 0
        rejects(
            "lost_authority", lambda c=change: service.heartbeat(Authority(**(vars(wrong) | c)))
        )


def test_reclaim_after_expiry_fences_the_stale_worker(fleet):
    service = fleet.service()
    _, job_id = fleet.scan()
    old = service.claim("worker-1", [], ["standard"])
    expire(fleet)
    assert service.reconcile() == {"expired_leases_closed": 1}
    job = fleet.job(job_id)
    assert job.state == "retry_wait"
    assert service.claim("worker-2", [], ["standard"]) is None  # backoff not over
    after_backoff(fleet)
    new = service.claim("worker-2", [], ["standard"])
    assert (new.attempt.generation, new.attempt.attempt_number) == (2, 2)
    for operation in (
        lambda: service.heartbeat(authority(old)),
        lambda: complete(service, old, manifest(old)),
        lambda: service.fail(authority(old), "tool_failed", "x"),
    ):
        rejects("lost_authority", operation)
    accepted = complete(service, new, manifest(new))
    assert accepted.already_accepted is False
    failure = fleet.query(
        "SELECT failure_category FROM fleet.attempts WHERE attempt_id = :a",
        a=old.attempt.attempt_id,
    )
    assert failure[0][0] == "lease_expired"


# Completion


def test_acquisition_completion_creates_one_scan_job(fleet):
    service = fleet.service()
    scan_id, _ = fleet.scan()
    claim = service.claim("worker-1", [], ["standard"])
    document = manifest(claim)
    first = complete(service, claim, document)
    # A retried request after a lost response returns the accepted result, nothing more.
    again = complete(service, claim, document)
    assert again == first.model_copy(update={"already_accepted": True})
    jobs = fleet.query(
        "SELECT stage, state, input FROM fleet.jobs WHERE scan_id = :s ORDER BY created_at",
        s=scan_id,
    )
    assert [(j.stage, j.state) for j in jobs] == [
        ("acquire", "succeeded"),
        ("repository_scan", "queued"),
    ]
    scan_input = jobs[1].input
    assert scan_input["archive"]["sha256"] == ARCHIVE_SHA
    assert fleet.scan_row(scan_id).input_identity["sha256"] == ARCHIVE_SHA
    scanned = service.claim("worker-2", [], ["standard"])
    assert scanned.input.kind == "scan"
    assert complete(service, scanned, manifest(scanned)).already_accepted is False


def test_a_different_manifest_cannot_replace_an_accepted_result(fleet):
    service = fleet.service()
    fleet.scan()
    claim = service.claim("worker-1", [], ["standard"])
    complete(service, claim, manifest(claim))
    changed = manifest(claim, tool_identity="9" * 64)
    rejects("result_already_accepted", lambda: complete(service, claim, changed))


@pytest.mark.parametrize(
    "change",
    [
        {"tenant_id": "tenant-b"},
        {"scan_id": "scan-other-000"},
        {"attempt_id": "att-other-0000"},
        {"generation": 2},
        {"policy_digest": "0" * 64},
    ],
)
def test_completion_checks_the_manifest_against_the_assignment(fleet, change):
    service = fleet.service()
    _, job_id = fleet.scan()
    claim = service.claim("worker-1", [], ["standard"])
    rejects("manifest_mismatch", lambda: complete(service, claim, manifest(claim, **change)))
    assert fleet.job(job_id).state == "running"
    assert fleet.query("SELECT count(*) FROM fleet.results")[0][0] == 0


def test_scan_input_must_match_the_captured_input(fleet):
    service = fleet.service()
    fleet.scan()
    complete(service, c := service.claim("w", [], ["standard"]), manifest(c))
    scanned = service.claim("w", [], ["standard"])
    other = {"kind": "git", "sha256": "9" * 64, "revision": "b" * 40}
    rejects(
        "manifest_mismatch",
        lambda: complete(service, scanned, manifest(scanned, input=other)),
    )


# Retries


def test_retries_are_bounded_then_dead(fleet):
    service = fleet.service()
    _, job_id = fleet.scan()
    for number in range(1, 4):
        after_backoff(fleet)
        claim = service.claim("worker-1", [], ["standard"])
        assert claim.attempt.attempt_number == number
        service.fail(authority(claim), "tool_failed", "tool_failed")
    # retry_ceiling 2: one first attempt and two retries.
    assert fleet.job(job_id).state == "dead"
    after_backoff(fleet)
    assert service.claim("worker-1", [], ["standard"]) is None


def test_non_retryable_failure_is_final(fleet):
    service = fleet.service()
    _, job_id = fleet.scan()
    claim = service.claim("worker-1", [], ["standard"])
    service.fail(authority(claim), "input_rejected", "input_rejected")
    assert fleet.job(job_id).state == "failed"


def test_backoff_grows_is_capped_and_deterministic(fleet):
    service = fleet.service(backoff_base_seconds=10, backoff_max_seconds=100)
    delays = [service.backoff("job-x", n).total_seconds() for n in range(1, 8)]
    assert delays == [service.backoff("job-x", n).total_seconds() for n in range(1, 8)]
    assert 8 <= delays[0] <= 12 and delays[-1] == 100
    assert delays == sorted(delays)


# Controls


def act(fleet, scan_id, action, key=None, version=None, tenant="tenant-a", **kwargs):
    version = fleet.scan_row(scan_id).control_version if version is None else version
    return fleet.service().act(
        tenant,
        scan_id,
        "operator",
        key or f"{scan_id}-{action}-{version}",
        version,
        action,
        f"test {action}",
        **kwargs,
    )


def test_pause_stops_new_claims_and_resume_reopens(fleet):
    service = fleet.service()
    scan_id, _ = fleet.scan()
    receipt = act(fleet, scan_id, "pause")
    assert receipt["desired_state"] == "paused" and receipt["control_version"] == 2
    assert service.claim("worker-1", [], ["standard"]) is None
    act(fleet, scan_id, "resume")
    assert service.claim("worker-1", [], ["standard"]) is not None


def test_pause_lets_running_work_finish(fleet):
    service = fleet.service()
    scan_id, _ = fleet.scan()
    claim = service.claim("worker-1", [], ["standard"])
    act(fleet, scan_id, "pause")
    assert service.heartbeat(authority(claim)).cancel_requested is False
    assert complete(service, claim, manifest(claim)).already_accepted is False


def test_pause_and_claim_serialize(fleet):
    service = fleet.service()
    for _ in range(10):
        scan_id, job_id = fleet.scan()
        version = fleet.scan_row(scan_id).control_version
        claim, receipt = together(
            lambda: service.claim("worker-1", [], ["standard"]),
            lambda s=scan_id, v=version: act(fleet, s, "pause", version=v),
        )
        assert not isinstance(receipt, Exception), receipt
        if claim is None:
            assert fleet.job(job_id).state == "queued"
        else:
            # The claim committed first; the pause recorded after it.
            events = fleet.query(
                "SELECT transition FROM fleet.events WHERE aggregate_id IN (:j, :s) "
                "AND transition IN ('claimed', 'pause') ORDER BY cursor",
                j=job_id,
                s=scan_id,
            )
            assert [e[0] for e in events] == ["claimed", "pause"]
        act(fleet, scan_id, "cancel")
        if claim is not None:
            service.fail(authority(claim), "cancelled", "cancelled")


def test_cancel_revokes_publication_and_reports_stopping(fleet):
    service = fleet.service()
    scan_id, job_id = fleet.scan()
    claim = service.claim("worker-1", [], ["standard"])
    receipt = act(fleet, scan_id, "cancel")
    assert receipt["stopping"] is True and receipt["affected_job_ids"] == [job_id]
    assert service.heartbeat(authority(claim)).cancel_requested is True
    rejects("lost_authority", lambda: complete(service, claim, manifest(claim)))
    service.fail(authority(claim), "cancelled", "cancelled")
    assert fleet.job(job_id).state == "cancelled"
    open_attempts = fleet.query("SELECT count(*) FROM fleet.attempts WHERE finished_at IS NULL")
    assert open_attempts[0][0] == 0


def test_cancel_and_completion_serialize(fleet):
    service = fleet.service()
    for _ in range(10):
        scan_id, job_id = fleet.scan()
        claim = service.claim("worker-1", [], ["standard"])
        version = fleet.scan_row(scan_id).control_version
        done, cancelled = together(
            lambda c=claim: complete(service, c, manifest(c)),
            lambda s=scan_id, v=version: act(fleet, s, "cancel", version=v),
        )
        results = fleet.query("SELECT count(*) FROM fleet.results WHERE job_id = :j", j=job_id)
        if isinstance(done, Exception):
            assert done.code == "lost_authority" and results[0][0] == 0
            assert fleet.job(job_id).state == "cancelled"
            service.fail(authority(claim), "cancelled", "cancelled")
        else:
            # Completion committed first: it stays as accepted history.
            assert results[0][0] == 1
            assert fleet.job(job_id).state == "succeeded"
            assert isinstance(cancelled, ContractRejected) or cancelled["affected_job_ids"] != [
                job_id
            ]
            if not isinstance(cancelled, ContractRejected):
                act(fleet, scan_id, "cancel")
        fleet.query("SELECT 1")
        # Clean the queue for the next round: cancel any dependent scan job.
        scan = fleet.scan_row(scan_id)
        if scan.desired_state != "cancelled":
            act(fleet, scan_id, "cancel")


def test_resume_after_cancel_creates_a_new_epoch(fleet):
    service = fleet.service()
    scan_id, job_id = fleet.scan()
    old = service.claim("worker-1", [], ["standard"])
    act(fleet, scan_id, "cancel")
    rejects("retry_allowance_required", lambda: act(fleet, scan_id, "resume", key="r1"))
    receipt = act(fleet, scan_id, "resume", key="r2", retry_allowance=1)
    assert receipt["execution_epoch"] == 2 and len(receipt["affected_job_ids"]) == 1
    # The old attempt is fenced: its epoch is gone.
    assert service.heartbeat(authority(old)).cancel_requested is True
    rejects("lost_authority", lambda: complete(service, old, manifest(old)))
    new = service.claim("worker-2", [], ["standard"])
    assert new.job.execution_epoch == 2 and new.job.job_id != job_id
    assert complete(service, new, manifest(new)).already_accepted is False


def test_retry_needs_an_allowance_and_respects_the_ceiling(fleet):
    service = fleet.service()
    scan_id, job_id = fleet.scan()
    claim = service.claim("worker-1", [], ["standard"])
    service.fail(authority(claim), "input_rejected", "input_rejected")
    assert {a["action"] for a in service.allowed_actions("tenant-a", scan_id) if a["allowed"]} == {
        "retry",
        "resume",
    }
    rejects("retry_allowance_required", lambda: act(fleet, scan_id, "retry", key="r0"))
    rejects(
        "retry_budget_exhausted", lambda: act(fleet, scan_id, "retry", key="r1", retry_allowance=11)
    )
    receipt = act(fleet, scan_id, "retry", key="r2", retry_allowance=1)
    assert receipt["affected_job_ids"] == [job_id]
    job = fleet.job(job_id)
    assert (job.state, job.retry_limit) == ("queued", 1)
    again = service.claim("worker-1", [], ["standard"])
    assert again.attempt.attempt_number == 2 and again.attempt.generation == 2


def test_idempotent_actions_and_versions(fleet):
    scan_id, _ = fleet.scan()
    first = act(fleet, scan_id, "pause", key="k1", version=1)
    # Lost response: the same request returns the stored receipt even though the version moved.
    assert act(fleet, scan_id, "pause", key="k1", version=1) == first
    rejects("idempotency_conflict", lambda: act(fleet, scan_id, "cancel", key="k1", version=1))
    rejects("stale_version", lambda: act(fleet, scan_id, "resume", key="k2", version=1))
    rejects("action_not_allowed", lambda: act(fleet, scan_id, "pause", key="k3"))
    audits = fleet.query(
        "SELECT operation FROM fleet.configuration_audits WHERE target = :s", s=scan_id
    )
    assert [a[0] for a in audits] == ["scan_pause"]


def test_concurrent_identical_actions_produce_one_receipt(fleet):
    scan_id, _ = fleet.scan()
    results = together(
        lambda: act(fleet, scan_id, "pause", key="same", version=1),
        lambda: act(fleet, scan_id, "pause", key="same", version=1),
    )
    assert not any(isinstance(r, Exception) for r in results), results
    assert results[0] == results[1]
    receipts = fleet.query("SELECT count(*) FROM fleet.mutation_receipts")
    assert receipts[0][0] == 1


def test_other_tenants_scans_are_not_found(fleet):
    scan_id, _ = fleet.scan("tenant-a")
    rejects("not_found", lambda: act(fleet, scan_id, "pause", tenant="tenant-b", version=1))
    rejects("not_found", lambda: fleet.service().allowed_actions("tenant-b", scan_id))


def test_configuration_changes_never_touch_a_pinned_scan(fleet):
    service = fleet.service()
    fleet.scan()
    with fleet.bind.begin() as c:
        c.execute(
            text(
                "UPDATE fleet.policy_versions SET settings = '{}'::jsonb, "
                "retired_at = now(), retired_by = 'a', retired_reason = 'r'"
            )
        )
    claim = service.claim("worker-1", [], ["standard"])
    assert claim.policy_settings.model_dump(mode="json") == POLICY


# Dispatch, fairness and capacity


def test_dispatch_suspension_blocks_claims(fleet):
    service = fleet.service()
    fleet.scan("tenant-a")
    fleet.scan("tenant-b")
    service.set_dispatch(None, "suspended", "maintenance", "admin", None)
    assert service.claim("worker-1", [], ["standard"]) is None
    rejects("stale_version", lambda: service.set_dispatch(None, "normal", "r", "admin", None))
    service.set_dispatch(None, "normal", "done", "admin", 1)
    service.set_dispatch("tenant-a", "suspended", "tenant hold", "admin", None)
    claim = service.claim("worker-1", [], ["standard"])
    assert claim.job.tenant_id == "tenant-b"
    assert service.claim("worker-1", [], ["standard"]) is None


def test_fair_order_prefers_the_tenant_with_least_running_work(fleet):
    service = fleet.service()
    for _ in range(3):
        fleet.scan("tenant-a")
    fleet.clock.offset_seconds += 5
    fleet.scan("tenant-b")
    first = service.claim("w1", [], ["standard"])
    second = service.claim("w2", [], ["standard"])
    assert (first.job.tenant_id, second.job.tenant_id) == ("tenant-a", "tenant-b")


def test_tenant_and_pool_caps_hold(fleet_db):
    fleet = Fleet(fleet_db, max_active_per_tenant=2, max_active_per_pool=3)
    service = fleet.service()
    for _ in range(4):
        fleet.scan("tenant-a")
    for _ in range(4):
        fleet.scan("tenant-b")
    tenants = [service.claim(f"w{n}", [], ["standard"]) for n in range(5)]
    taken = [c.job.tenant_id for c in tenants if c is not None]
    assert len(taken) == 3 and max(taken.count("tenant-a"), taken.count("tenant-b")) == 2


def test_tenant_cap_holds_under_concurrent_claims(fleet_db):
    fleet = Fleet(fleet_db, max_active_per_tenant=2, max_active_per_pool=100)
    for _ in range(6):
        fleet.scan("tenant-a")
    results = together(
        *(lambda n=n: fleet.service().claim(f"w{n}", [], ["standard"]) for n in range(6))
    )
    assert sum(r is not None for r in results) == 2


def test_waiting_work_ages_past_newer_high_priority_work(fleet_db):
    fleet = Fleet(fleet_db, aging_seconds=10)
    service = fleet.service()
    _, old = fleet.scan(priority=0)
    fleet.clock.offset_seconds += 1000
    fleet.scan(priority=60)
    assert service.claim("w1", [], ["standard"]).job.job_id == old


def test_required_capabilities_must_be_offered(fleet):
    service = fleet.service()
    _, job_id = fleet.scan(capabilities=("joern-4.0.625",))
    assert service.claim("w1", ["other"], ["standard"]) is None
    assert service.claim("w1", ["joern-4.0.625", "other"], ["standard"]).job.job_id == job_id


# Reconciliation and recovery


def test_two_reconcilers_close_each_expired_lease_once(fleet_db):
    fleet = Fleet(fleet_db, max_active_per_pool=100, max_active_per_tenant=100)
    service = fleet.service()
    for _ in range(8):
        fleet.scan()
    for n in range(8):
        service.claim(f"w{n}", [], ["standard"])
    expire(fleet)
    results = together(lambda: fleet.service().reconcile(), lambda: fleet.service().reconcile())
    assert sum(r["expired_leases_closed"] for r in results) == 8
    assert fleet.query("SELECT count(*) FROM fleet.jobs WHERE state = 'retry_wait'")[0][0] == 8


def test_controller_killed_between_transactions_loses_nothing(fleet_db, monkeypatch):
    fleet = Fleet(fleet_db, max_active_per_pool=100, max_active_per_tenant=100)
    service = fleet.service()
    for _ in range(4):
        fleet.scan()
    for n in range(4):
        service.claim(f"w{n}", [], ["standard"])
    expire(fleet)
    real, calls = QueueService._reconcile_one, []

    def crash_after_one(self, item):
        if calls:
            raise SystemExit("controller killed")
        calls.append(item)
        return real(self, item)

    monkeypatch.setattr(QueueService, "_reconcile_one", crash_after_one)
    with pytest.raises(SystemExit):
        service.reconcile()
    monkeypatch.setattr(QueueService, "_reconcile_one", real)
    # A restarted controller finishes the batch; every job is still discoverable.
    assert fleet.service().reconcile() == {"expired_leases_closed": 3}
    states = fleet.query("SELECT state, count(*) FROM fleet.jobs GROUP BY state")
    assert dict(states) == {"retry_wait": 4}


def test_killed_worker_process_is_recovered(fleet):
    _, job_id = fleet.scan()
    url = fleet.db.url(fleet.db.runtime).render_as_string(hide_password=False)
    code = (
        "import os, sys\n"
        "from veriflow.fleet import persistence\n"
        "from veriflow.fleet.config import DatabaseSettings, QueueSettings\n"
        "from veriflow.fleet.queue import QueueService\n"
        "bind = persistence.engine(sys.argv[1], DatabaseSettings())\n"
        "claim = QueueService(bind, QueueSettings()).claim('doomed', [], ['standard'])\n"
        "print(claim.attempt.attempt_id, flush=True)\n"
        "os.kill(os.getpid(), 9)\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", code, url], capture_output=True, text=True, timeout=60
    )
    assert done.returncode == -9 and done.stdout.strip().startswith("att-")
    assert fleet.job(job_id).state == "running"
    expire(fleet)
    service = fleet.service()
    assert service.reconcile()["expired_leases_closed"] == 1
    after_backoff(fleet)
    claim = service.claim("worker-2", [], ["standard"])
    assert claim.job.job_id == job_id and claim.attempt.generation == 2


def test_every_transition_writes_ordered_events(fleet):
    service = fleet.service()
    scan_id, job_id = fleet.scan()
    claim = service.claim("w", [], ["standard"])
    complete(service, claim, manifest(claim))
    events = fleet.query(
        "SELECT aggregate, transition, sequence FROM fleet.events WHERE aggregate_id IN (:s, :j) "
        "ORDER BY cursor",
        s=scan_id,
        j=job_id,
    )
    assert [(e.aggregate, e.transition) for e in events] == [
        ("scan", "created"),
        ("job", "queued"),
        ("job", "claimed"),
        ("job", "succeeded"),
        ("scan", "input_captured"),
    ]
    assert [e.sequence for e in events if e.aggregate == "job"] == [1, 2, 3]


def test_metrics_report_depth_age_and_leases(fleet):
    service = fleet.service()
    fleet.scan()
    fleet.scan()
    service.claim("w", [], ["standard"])
    fleet.clock.offset_seconds += 30
    metrics = service.metrics()
    depth = {(m["state"], m["resource_class"]): m["count"] for m in metrics["jobs"]}
    assert depth == {("queued", "standard"): 1, ("running", "standard"): 1}
    assert metrics["oldest_eligible_seconds"]["standard"] >= 30
    assert metrics["live_leases"] == 1 and metrics["expired_leases"] == 0
    expire(fleet)
    assert service.metrics()["expired_leases"] == 1


def test_errors_never_carry_database_detail(fleet):
    digest = hashlib.sha256(b"x").hexdigest()
    with pytest.raises(Exception) as caught:
        fleet.service().create_scan(
            "tenant-a",
            "sub-missing",
            1,
            "r",
            "pol-tenant-a",
            1,
            digest,
            POLICY,
            ACQUIRE,
            "operator",
        )
    assert "INSERT" not in str(caught.value) and "sub-missing" not in str(caught.value)
