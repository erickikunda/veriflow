import json
import threading

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError, ProgrammingError
from typer.testing import CliRunner

from veriflow.cli import app
from veriflow.domain import VeriFlowError
from veriflow.fleet import persistence
from veriflow.fleet.config import DatabaseSettings

pytestmark = pytest.mark.postgres
D = "a" * 64


def migrated(db, target="head", grant=True):
    migrator = db.engine(db.migrator)
    assert persistence.migrate(migrator, target) == (
        persistence.HEAD if target == "head" else target
    )
    if grant:
        persistence.grant_runtime(migrator, db.runtime)
    return migrator


def insert(connection, table, **values):
    columns = ", ".join(values)
    marks = ", ".join(f":{name}" for name in values)
    params = {k: json.dumps(v) if isinstance(v, dict | list) else v for k, v in values.items()}
    connection.execute(text(f"INSERT INTO fleet.{table} ({columns}) VALUES ({marks})"), params)


def seed(connection, tenant="tenant-a", suffix="a", job_input=True):
    """One full chain for a tenant: policy, version, submission, item, scan, job, attempt."""
    insert(connection, "tenants", tenant_id=tenant)
    insert(
        connection,
        "policies",
        policy_id=f"pol-{suffix}",
        tenant_id=tenant,
        name="p",
        created_by="admin",
    )
    insert(
        connection,
        "policy_drafts",
        draft_id=f"draft-{suffix}",
        tenant_id=tenant,
        policy_id=f"pol-{suffix}",
        revision=1,
        settings={},
        author="admin",
    )
    insert(
        connection,
        "policy_versions",
        tenant_id=tenant,
        policy_id=f"pol-{suffix}",
        version=1,
        settings={},
        policy_digest=D,
        template_id="repository-scan-v1",
        template_version=1,
        source_draft_id=f"draft-{suffix}",
        source_draft_revision=1,
        published_by="admin",
    )
    insert(
        connection,
        "submissions",
        submission_id=f"sub-{suffix}",
        tenant_id=tenant,
        principal="operator",
        idempotency_key=f"key-{suffix}",
        payload_digest=D,
        policy_id=f"pol-{suffix}",
        policy_version=1,
        policy_digest=D,
        admitted=1,
        rejected=0,
        status="accepted",
    )
    insert(
        connection,
        "submission_items",
        submission_id=f"sub-{suffix}",
        row_number=1,
        tenant_id=tenant,
        repository_id="repo",
        outcome="admitted",
        source_request={},
    )
    insert(
        connection,
        "scans",
        scan_id=f"scan-{suffix}",
        tenant_id=tenant,
        submission_id=f"sub-{suffix}",
        row_number=1,
        repository_id="repo",
        policy_id=f"pol-{suffix}",
        policy_version=1,
        policy_digest=D,
        effective_policy={},
        desired_state="active",
    )
    job(connection, tenant, f"scan-{suffix}", f"job-{suffix}", with_input=job_input)
    attempt(connection, tenant, f"job-{suffix}", f"att-{suffix}")


def job(connection, tenant, scan, job_id, with_input=True, **changes):
    values = dict(
        job_id=job_id,
        tenant_id=tenant,
        scan_id=scan,
        stage="repository_scan",
        logical_key="scan",
        state="queued",
        priority=50,
        resource_class="standard",
        required_capabilities=[],
        retry_limit=2,
        execution_epoch=1,
    )
    if with_input:
        values["input"] = {}
    insert(connection, "jobs", **(values | changes))


def attempt(connection, tenant, job_id, attempt_id, **changes):
    values = dict(
        attempt_id=attempt_id,
        tenant_id=tenant,
        job_id=job_id,
        attempt_number=1,
        owner="worker-1",
        generation=1,
        execution_epoch=1,
        lease_expires_at="2026-11-04T00:05:00Z",
    )
    insert(connection, "attempts", **(values | changes))


def rejects(bind, statement, error=IntegrityError):
    """The statement fails in its own transaction, which rolls back."""
    with pytest.raises(error):
        with bind.begin() as connection:
            statement(connection)


@pytest.fixture
def seeded(fleet_db):
    migrated(fleet_db)
    runtime = fleet_db.engine(fleet_db.runtime)
    with runtime.begin() as connection:
        seed(connection, "tenant-a", "a")
        seed(connection, "tenant-b", "b")
    return runtime


# Lifecycle


def test_fresh_install_reaches_head_and_the_runtime_check_passes(fleet_db):
    migrator = migrated(fleet_db)
    runtime = fleet_db.engine(fleet_db.runtime)
    assert persistence.check_schema(runtime) == persistence.HEAD
    with migrator.connect() as connection:
        tables = connection.execute(
            text("SELECT count(*) FROM information_schema.tables WHERE table_schema = 'fleet'")
        ).scalar()
    # Every metadata table plus the fleet version table.
    assert tables == len(persistence.metadata.tables) + 1


def test_schema_check_refuses_and_never_migrates(fleet_db):
    runtime = fleet_db.engine(fleet_db.runtime)
    with pytest.raises(VeriFlowError, match="not migrated"):
        persistence.check_schema(runtime)
    migrator = migrated(fleet_db, "f0001")
    with pytest.raises(VeriFlowError, match="at f0001"):
        persistence.check_schema(runtime)
    with migrator.connect() as connection:
        assert persistence.revision(connection) == "f0001"
    with migrator.begin() as connection:
        connection.execute(text("UPDATE fleet.fleet_alembic_version SET version_num = 'f9999'"))
    with pytest.raises(VeriFlowError, match="at f9999"):
        persistence.check_schema(runtime)


def test_upgrade_and_restart_preserve_data(fleet_db):
    migrated(fleet_db, "f0001")
    runtime = fleet_db.engine(fleet_db.runtime)
    with runtime.begin() as connection:
        # Before f0003 jobs have no input column.
        seed(connection, job_input=False)
    migrated(fleet_db)
    # A restart is a new pool with new connections.
    restarted = fleet_db.engine(fleet_db.runtime)
    with restarted.connect() as connection:
        assert connection.execute(text("SELECT scan_id FROM fleet.scans")).scalar() == "scan-a"
        assert connection.execute(text("SELECT count(*) FROM fleet.attempts")).scalar() == 1
        # f0003 backfilled an empty input document; it never guesses a source.
        assert connection.execute(text("SELECT input FROM fleet.jobs")).scalar() == {}
    assert persistence.check_schema(restarted) == persistence.HEAD


def test_migrations_produce_exactly_the_runtime_metadata(fleet_db):
    migrator = migrated(fleet_db)
    with migrator.connect() as connection:
        context = MigrationContext.configure(
            connection,
            opts={
                "include_schemas": True,
                "include_name": lambda name, kind, _: (
                    name == "fleet"
                    if kind == "schema"
                    else not (kind == "table" and name == persistence.VERSION_TABLE)
                ),
            },
        )
        assert compare_metadata(context, persistence.metadata) == []


def test_concurrent_migrations_are_serialized(fleet_db):
    results, barrier = [], threading.Barrier(2)

    def run():
        bind = fleet_db.engine(fleet_db.migrator)
        barrier.wait()
        results.append(persistence.migrate(bind))

    threads = [threading.Thread(target=run) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results == [persistence.HEAD, persistence.HEAD]
    with fleet_db.engine(fleet_db.migrator).connect() as connection:
        rows = connection.execute(text("SELECT count(*) FROM fleet.fleet_alembic_version"))
        assert rows.scalar() == 1


def test_downgrade_is_refused(fleet_db):
    migrator = migrated(fleet_db)
    with pytest.raises(NotImplementedError, match="forward fix"):
        with migrator.begin() as connection:
            command.downgrade(persistence.alembic_config(connection), "f0001")
    with migrator.connect() as connection:
        assert persistence.revision(connection) == persistence.HEAD


# Roles


@pytest.mark.parametrize(
    "statement",
    [
        "CREATE TABLE fleet.extra (id int)",
        "CREATE TABLE public.extra (id int)",
        "ALTER TABLE fleet.jobs ADD COLUMN extra int",
        "DROP TABLE fleet.events",
        "CREATE SCHEMA other",
        "UPDATE fleet.fleet_alembic_version SET version_num = 'f0001'",
        "TRUNCATE fleet.jobs",
    ],
)
def test_runtime_role_has_no_ddl(fleet_db, statement):
    migrated(fleet_db)
    runtime = fleet_db.engine(fleet_db.runtime)
    rejects(runtime, lambda c: c.execute(text(statement)), ProgrammingError)


def test_runtime_role_cannot_migrate_but_can_write_data(fleet_db):
    migrated(fleet_db, "f0001")
    runtime = fleet_db.engine(fleet_db.runtime)
    with pytest.raises(VeriFlowError, match="Fleet migration failed"):
        persistence.migrate(runtime)
    with runtime.begin() as connection:
        insert(connection, "tenants", tenant_id="tenant-a")


def test_runtime_role_name_is_validated(fleet_db):
    migrator = migrated(fleet_db, grant=False)
    with pytest.raises(VeriFlowError, match="plain lower-case"):
        persistence.grant_runtime(migrator, "app; DROP SCHEMA fleet CASCADE")


# Constraints


def test_submission_idempotency_key_is_unique_per_principal(seeded):
    duplicate = dict(
        tenant_id="tenant-a",
        principal="operator",
        idempotency_key="key-a",
        payload_digest=D,
        policy_id="pol-a",
        policy_version=1,
        policy_digest=D,
        admitted=0,
        rejected=0,
        status="rejected",
    )
    rejects(seeded, lambda c: insert(c, "submissions", submission_id="sub-x", **duplicate))
    with seeded.begin() as connection:
        insert(
            connection, "submissions", submission_id="sub-y", **(duplicate | {"principal": "other"})
        )


def test_concurrent_duplicate_submissions_leave_one_row(seeded):
    barrier, outcomes = threading.Barrier(2), []

    def submit(number):
        try:
            with seeded.begin() as connection:
                barrier.wait()
                insert(
                    connection,
                    "submissions",
                    submission_id=f"race-{number}",
                    tenant_id="tenant-a",
                    principal="racer",
                    idempotency_key="same",
                    payload_digest=D,
                    policy_id="pol-a",
                    policy_version=1,
                    policy_digest=D,
                    admitted=0,
                    rejected=0,
                    status="rejected",
                )
            outcomes.append("ok")
        except IntegrityError:
            outcomes.append("conflict")

    threads = [threading.Thread(target=submit, args=(n,)) for n in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(outcomes) == ["conflict", "ok"]


@pytest.mark.parametrize(
    "statement",
    [
        # A tenant-b scan cannot point at a tenant-a submission row.
        lambda c: insert(
            c,
            "scans",
            scan_id="scan-x",
            tenant_id="tenant-b",
            submission_id="sub-a",
            row_number=1,
            repository_id="r",
            policy_id="pol-b",
            policy_version=1,
            policy_digest=D,
            effective_policy={},
            desired_state="active",
        ),
        # ...nor at another tenant's policy version.
        lambda c: insert(
            c,
            "submissions",
            submission_id="sub-x",
            tenant_id="tenant-b",
            principal="o",
            idempotency_key="k",
            payload_digest=D,
            policy_id="pol-a",
            policy_version=1,
            policy_digest=D,
            admitted=0,
            rejected=0,
            status="rejected",
        ),
        lambda c: job(c, "tenant-b", "scan-a", "job-x"),
        lambda c: attempt(c, "tenant-b", "job-a", "att-x"),
        lambda c: insert(
            c,
            "events",
            event_id="ev-x",
            tenant_id="tenant-c",
            aggregate="scan",
            aggregate_id="scan-a",
            sequence=1,
            actor="a",
            transition="created",
        ),
        lambda c: insert(
            c,
            "model_operations",
            operation_id="op-x",
            tenant_id="tenant-b",
            scan_id="scan-a",
            operation_key="k",
            kind="advisory",
            model_reference="m",
            request_digest=D,
            state="reserved",
            reserved_micro_usd=1,
        ),
    ],
)
def test_cross_tenant_references_are_rejected(seeded, statement):
    rejects(seeded, statement)


def result(connection, result_id, job_id="job-a", attempt_id="att-a", epoch=1, tenant="tenant-a"):
    insert(
        connection,
        "results",
        result_id=result_id,
        tenant_id=tenant,
        job_id=job_id,
        execution_epoch=epoch,
        attempt_id=attempt_id,
        manifest_digest=D,
        manifest={},
        provenance={},
    )


def test_one_accepted_result_per_job_and_epoch(seeded):
    with seeded.begin() as connection:
        result(connection, "res-1")
    rejects(seeded, lambda c: result(c, "res-2"))


def test_a_result_must_come_from_this_jobs_attempt_and_epoch(seeded):
    rejects(seeded, lambda c: result(c, "res-1", attempt_id="att-b"))
    rejects(seeded, lambda c: result(c, "res-1", epoch=2))
    rejects(seeded, lambda c: result(c, "res-1", job_id="job-b", attempt_id="att-b"))


def test_coverage_cannot_cross_tenants(seeded):
    with seeded.begin() as connection:
        result(connection, "res-1")
    rejects(
        seeded,
        lambda c: insert(
            c,
            "coverage",
            result_id="res-1",
            profile_id="python/x",
            tenant_id="tenant-b",
            outcome="completed",
        ),
    )
    rejects(
        seeded,
        lambda c: insert(
            c,
            "coverage",
            result_id="res-1",
            profile_id="python/x",
            tenant_id="tenant-a",
            outcome="clean",
        ),
    )


def test_jobs_are_unique_per_logical_key_and_epoch(seeded):
    rejects(seeded, lambda c: job(c, "tenant-a", "scan-a", "job-dup"))
    with seeded.begin() as connection:
        job(connection, "tenant-a", "scan-a", "job-epoch-2", execution_epoch=2)


def test_attempt_numbers_and_generations_are_unique(seeded):
    rejects(seeded, lambda c: attempt(c, "tenant-a", "job-a", "att-x"))
    rejects(seeded, lambda c: attempt(c, "tenant-a", "job-a", "att-x", attempt_number=2))
    with seeded.begin() as connection:
        attempt(connection, "tenant-a", "job-a", "att-2", attempt_number=2, generation=2)


@pytest.mark.parametrize(
    "changes",
    [
        {"state": "blocked"},
        {"blocked_reason": "budget"},
        {"state": "blocked", "blocked_reason": "weather"},
        {"state": "done"},
        {"priority": 101},
        {"retry_limit": 11},
        {"stage": "anything"},
    ],
)
def test_job_state_rules_are_checked(seeded, changes):
    rejects(seeded, lambda c: job(c, "tenant-a", "scan-a", "job-x", logical_key="x", **changes))


def test_one_published_version_per_draft_revision(seeded):
    rejects(
        seeded,
        lambda c: insert(
            c,
            "policy_versions",
            tenant_id="tenant-a",
            policy_id="pol-a",
            version=2,
            settings={},
            policy_digest=D,
            template_id="repository-scan-v1",
            template_version=1,
            source_draft_id="draft-a",
            source_draft_revision=1,
            published_by="admin",
        ),
    )


def test_event_sequences_are_unique_per_aggregate(seeded):
    def event(event_id, sequence):
        return lambda c: insert(
            c,
            "events",
            event_id=event_id,
            tenant_id="tenant-a",
            aggregate="scan",
            aggregate_id="scan-a",
            sequence=sequence,
            actor="a",
            transition="created",
        )

    with seeded.begin() as connection:
        event("ev-1", 1)(connection)
    rejects(seeded, event("ev-2", 1))
    with seeded.begin() as connection:
        event("ev-3", 2)(connection)


@pytest.mark.parametrize(
    ("table", "values"),
    [
        (
            "model_operations",
            dict(
                operation_id="op-x",
                tenant_id="tenant-a",
                scan_id="scan-a",
                operation_key="k",
                kind="advisory",
                model_reference="m",
                request_digest=D,
                state="reserved",
                reserved_micro_usd=-1,
            ),
        ),
        (
            "progress_snapshots",
            dict(
                attempt_id="att-a",
                tenant_id="tenant-a",
                scan_id="scan-a",
                generation=1,
                last_sequence=1,
                phase="scan",
                state="running",
                completed_units=5,
                total_units=3,
                unit="profiles",
                observed_at="2026-11-04T00:00:00Z",
            ),
        ),
        (
            "log_chunks",
            dict(
                attempt_id="att-a",
                chunk_number=1,
                tenant_id="tenant-a",
                first_cursor=1,
                last_cursor=2,
                entries=201,
                byte_length=10,
                object_key="k",
                sha256=D,
            ),
        ),
        (
            "configuration_audits",
            dict(
                audit_id="au-1",
                tenant_id=None,
                scope="tenant",
                actor="a",
                operation="publish",
                operation_key="k",
                target="t",
                succeeded=True,
            ),
        ),
    ],
)
def test_bounded_values_are_checked(seeded, table, values):
    rejects(seeded, lambda c: insert(c, table, **values))


def test_model_operation_keys_are_unique_per_scan(seeded):
    values = dict(
        tenant_id="tenant-a",
        scan_id="scan-a",
        operation_key="k",
        kind="advisory",
        model_reference="m",
        request_digest=D,
        state="reserved",
        reserved_micro_usd=10,
    )
    with seeded.begin() as connection:
        insert(connection, "model_operations", operation_id="op-1", **values)
    rejects(seeded, lambda c: insert(c, "model_operations", operation_id="op-2", **values))


def test_timestamps_are_zoned_and_money_is_integer(fleet_db):
    migrator = migrated(fleet_db)
    with migrator.connect() as connection:
        columns = connection.execute(
            text(
                "SELECT column_name, data_type FROM information_schema.columns "
                "WHERE table_schema = 'fleet'"
            )
        ).all()
    stamps = {kind for name, kind in columns if name.endswith("_at")}
    assert stamps == {"timestamp with time zone"}
    money = {kind for name, kind in columns if name.endswith("micro_usd")}
    assert money == {"bigint"}


# Engines


def test_statement_deadline_applies_and_errors_hide_the_url(fleet_db):
    migrated(fleet_db)
    settings = DatabaseSettings(statement_timeout_ms=200, pool_size=2, max_overflow=0)
    runtime = fleet_db.engine(fleet_db.runtime, settings)

    def slow():
        with runtime.connect() as connection:
            connection.execute(text("SELECT pg_sleep(2)"))

    with pytest.raises(VeriFlowError) as caught:
        persistence.safe(slow, "Query failed")
    assert "QueryCanceled" in str(caught.value)
    assert fleet_db.runtime not in str(caught.value) and "postgresql" not in str(caught.value)
    assert runtime.pool.size() == 2


def test_lock_deadline_stops_a_blocked_writer(seeded, fleet_db):
    holder = fleet_db.engine(fleet_db.runtime)
    waiter = fleet_db.engine(fleet_db.runtime, DatabaseSettings(lock_timeout_ms=100))
    with holder.begin() as connection:
        connection.execute(text("SELECT * FROM fleet.jobs WHERE job_id = 'job-a' FOR UPDATE"))
        with pytest.raises(DBAPIError, match="lock timeout"):
            with waiter.begin() as other:
                other.execute(text("UPDATE fleet.jobs SET priority = 1 WHERE job_id = 'job-a'"))


# CLI


def test_cli_migrates_with_the_migration_role_and_checks_with_the_runtime_role(
    fleet_db, tmp_path, monkeypatch
):
    from pathlib import Path

    document = json.loads((Path(__file__).parents[2] / "examples/fleet-config.json").read_text())
    document["migration_database_url_env"] = "TEST_FLEET_MIGRATION_URL"
    document["database_url_env"] = "TEST_FLEET_RUNTIME_URL"
    config = tmp_path / "fleet.json"
    config.write_text(json.dumps(document))
    monkeypatch.setenv(
        "TEST_FLEET_MIGRATION_URL",
        fleet_db.url(fleet_db.migrator).render_as_string(hide_password=False),
    )
    runner = CliRunner()
    status = runner.invoke(app, ["fleet", "db-status", "--config", str(config)])
    assert status.exit_code == 1
    monkeypatch.setenv(
        "TEST_FLEET_RUNTIME_URL",
        fleet_db.url(fleet_db.runtime).render_as_string(hide_password=False),
    )
    status = runner.invoke(app, ["fleet", "db-status", "--config", str(config)])
    assert status.exit_code == 1 and "not migrated" in status.output
    migrate = runner.invoke(
        app, ["fleet", "migrate", "--config", str(config), "--grant-runtime", fleet_db.runtime]
    )
    assert migrate.exit_code == 0, migrate.output
    assert json.loads(migrate.stdout)["schema_revision"] == persistence.HEAD
    status = runner.invoke(app, ["fleet", "db-status", "--config", str(config)])
    assert status.exit_code == 0, status.output
    assert json.loads(status.stdout) == {"schema_revision": persistence.HEAD, "status": "current"}


def test_pool_exhaustion_is_a_controlled_error(fleet_db):
    migrated(fleet_db)
    settings = DatabaseSettings(pool_size=1, max_overflow=0, pool_timeout_seconds=1)
    runtime = fleet_db.engine(fleet_db.runtime, settings)
    with runtime.connect() as held:
        with pytest.raises(VeriFlowError) as caught:
            persistence.check_schema(runtime)
        assert str(caught.value) == "Fleet database is unavailable (TimeoutError)"
        assert fleet_db.runtime not in str(caught.value)
        assert held.execute(text("SELECT 1")).scalar() == 1
    # The pool recovers once the connection is returned.
    assert persistence.check_schema(runtime) == persistence.HEAD
