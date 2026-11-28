"""Host acceptance for fleet F05: two workers, real Joern, real PostgreSQL, one killed worker.

Usage:
  VERIFLOW_FLEET_TEST_DATABASE_URL=postgresql://admin@127.0.0.1:55432/veriflow_test \\
  uv run python scripts/validate_fleet_loop.py work/<new-dir> --joern-home <joern-cli>

It creates a throw-away database, scans the Java vulnerable and fixed fixtures through retained
acquisition, SIGKILLs the first worker (and its runner) during a repository scan, and checks
that the second worker finishes every scan with exact reports. It is a development-backend run
on one host, not the restricted container or cluster qualification.
"""

import argparse
import io
import json
import os
import signal
import subprocess
import sys
import time
import uuid
import zipfile
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from veriflow.fleet import persistence  # noqa: E402
from veriflow.fleet.config import DatabaseSettings, FleetConfig, QueueSettings  # noqa: E402
from veriflow.fleet.policies import PolicySettings, policy_digest  # noqa: E402
from veriflow.fleet.queue import QueueService  # noqa: E402

TENANT = "tenant-a00"
FIXTURES = {"vulnerable": 1, "fixed": 0}  # java/default candidates per fixture
PROFILES = ["java/default", "java/java-spring-file-path-v1", "python/default"]


def zip_fixture(name, target):
    buffer = io.BytesIO()
    base = ROOT / "tests" / "fixtures" / "joern-java" / name
    with zipfile.ZipFile(buffer, "w") as handle:
        for path in sorted(base.rglob("*")):
            if path.is_file():
                handle.write(path, path.relative_to(base).as_posix())
    target.write_bytes(buffer.getvalue())


def seed(bind, policy, digest_value, rows):
    with bind.begin() as c:
        c.execute(text("INSERT INTO fleet.tenants (tenant_id) VALUES (:t)"), {"t": TENANT})
        c.execute(
            text(
                "INSERT INTO fleet.policies (policy_id, tenant_id, name, created_by) "
                "VALUES ('pol-a', :t, 'acceptance', 'admin')"
            ),
            {"t": TENANT},
        )
        c.execute(
            text(
                "INSERT INTO fleet.policy_drafts (draft_id, tenant_id, policy_id, revision, "
                "settings, author) VALUES ('draft-a', :t, 'pol-a', 1, CAST(:s AS jsonb), 'admin')"
            ),
            {"t": TENANT, "s": json.dumps(policy)},
        )
        c.execute(
            text(
                "INSERT INTO fleet.policy_versions (tenant_id, policy_id, version, settings, "
                "policy_digest, template_id, template_version, source_draft_id, "
                "source_draft_revision, published_by) VALUES (:t, 'pol-a', 1, CAST(:s AS jsonb), "
                ":d, 'repository-scan-v1', 1, 'draft-a', 1, 'admin')"
            ),
            {"t": TENANT, "s": json.dumps(policy), "d": digest_value},
        )
        c.execute(
            text(
                "INSERT INTO fleet.submissions (submission_id, tenant_id, principal, "
                "idempotency_key, payload_digest, policy_id, policy_version, policy_digest, "
                "admitted, rejected, status) VALUES ('sub-a', :t, 'operator', 'sub-a', :d, "
                "'pol-a', 1, :d, :n, 0, 'accepted')"
            ),
            {"t": TENANT, "d": digest_value, "n": rows},
        )
        for row in range(1, rows + 1):
            c.execute(
                text(
                    "INSERT INTO fleet.submission_items (submission_id, row_number, tenant_id, "
                    "repository_id, outcome, source_request) VALUES ('sub-a', :r, :t, :repo, "
                    "'admitted', '{}')"
                ),
                {"r": row, "t": TENANT, "repo": f"synthetic/java-{row}"},
            )


def query(bind, sql, **params):
    with bind.connect() as c:
        return c.execute(text(sql), params).all()


def start_worker(owner, config, output, joern_home, retained, env):
    log = (output / f"{owner}.log").open("wb")
    return subprocess.Popen(
        [
            str(Path(sys.executable).parent / "veriflow"),
            "fleet",
            "worker",
            "--config",
            str(config),
            "--owner",
            owner,
            "--workspace",
            str(output / f"scratch-{owner}"),
            "--joern-home",
            str(joern_home),
            "--retained-root",
            str(retained),
            "--retained-integration",
            "integration-retained",
            "--idle-seconds",
            "1",
        ],
        stdout=log,
        stderr=subprocess.STDOUT,
        env=env,
        start_new_session=True,
    )


def kill_tree(process):
    """SIGKILL the worker and its runner group, as a pod deletion would."""
    children = subprocess.run(
        ["pgrep", "-P", str(process.pid)], capture_output=True, text=True, check=False
    ).stdout.split()
    for pid in children:
        try:
            os.killpg(int(pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    os.killpg(process.pid, signal.SIGKILL)
    process.wait(30)
    return len(children)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--joern-home", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=900)
    args = parser.parse_args()
    output = args.output.absolute()
    output.mkdir(parents=True)  # must not exist yet
    admin_url = os.environ["VERIFLOW_FLEET_TEST_DATABASE_URL"]
    admin = create_engine(
        make_url(admin_url).set(drivername="postgresql+psycopg"), isolation_level="AUTOCOMMIT"
    )
    name = f"fleet_f05_{uuid.uuid4().hex[:10]}"
    with admin.connect() as c:
        c.execute(text(f"CREATE DATABASE {name}"))
    url = make_url(admin_url).set(drivername="postgresql+psycopg", database=name)
    cases, workers = {}, []
    report = {"schema_version": "1", "report_kind": "fleet_f05_local_loop", "passed": False}
    bind = persistence.engine(url, DatabaseSettings())
    try:
        persistence.migrate(bind)
        document = json.loads((ROOT / "examples" / "fleet-config.json").read_text())
        document["database_url_env"] = "VERIFLOW_FLEET_ACCEPTANCE_URL"
        document["queue"] = {
            "lease_seconds": 10,
            "backoff_base_seconds": 1,
            "backoff_max_seconds": 2,
        }
        document["artifact_backend"]["directory"] = str(output / "objects")
        config_path = output / "fleet.json"
        config_path.write_text(json.dumps(document, indent=2))
        config = FleetConfig.model_validate_json(json.dumps(document))
        policy = json.loads((ROOT / "examples" / "fleet-policy-discovery-only.json").read_text())
        policy["profiles"] = PROFILES
        settings = PolicySettings.model_validate(policy, strict=False)
        digest_value = policy_digest(settings, config.catalog)
        seed(bind, policy, digest_value, len(FIXTURES))
        retained = output / "retained"
        retained.mkdir()
        queue = QueueService(
            bind,
            QueueSettings(**document["queue"]),
            artifact_root=document["artifact_backend"]["prefix"],
        )
        scans = {}
        for row, fixture in enumerate(FIXTURES, start=1):
            zip_fixture(fixture, retained / f"{fixture}.zip")
            scans[fixture], _ = queue.create_scan(
                TENANT,
                "sub-a",
                row,
                f"synthetic/java-{fixture}",
                "pol-a",
                1,
                digest_value,
                policy,
                {
                    "kind": "acquisition",
                    "source": {
                        "integration_id": "integration-retained",
                        "kind": "retained",
                        "locator": f"{fixture}.zip",
                    },
                    "max_archive_bytes": 1 << 24,
                },
                "operator",
            )
        env = {
            key: os.environ[key]
            for key in ("PATH", "HOME", "LANG", "JAVA_HOME")
            if key in os.environ
        }
        env["VERIFLOW_FLEET_ACCEPTANCE_URL"] = url.render_as_string(hide_password=False)
        env["PYTHONPATH"] = str(ROOT / "src")
        started = time.monotonic()
        processes = {
            owner: start_worker(owner, config_path, output, args.joern_home, retained, env)
            for owner in ("worker-a", "worker-b")
        }
        workers.extend(processes.values())
        # Both workers run together; kill whichever first holds a repository scan in progress.
        killed = None
        while time.monotonic() - started < args.timeout and killed is None:
            running = query(
                bind,
                "SELECT j.job_id, a.owner FROM fleet.jobs j JOIN fleet.attempts a "
                "ON a.job_id = j.job_id JOIN fleet.progress_snapshots p "
                "ON p.attempt_id = a.attempt_id WHERE j.stage = 'repository_scan' "
                "AND a.finished_at IS NULL AND p.phase = 'scan'",
            )
            if running:
                owner = running[0].owner
                killed = {
                    "job_id": running[0].job_id,
                    "owner": owner,
                    "children": kill_tree(processes[owner]),
                }
            time.sleep(0.2)
        cases["worker_killed_during_scan"] = killed is not None
        survivor = "worker-b" if killed is None or killed["owner"] == "worker-a" else "worker-a"
        second = processes[survivor]
        claimed = {row.owner for row in query(bind, "SELECT DISTINCT owner FROM fleet.attempts")}
        cases["both_workers_claimed_work"] = claimed == {"worker-a", "worker-b"}
        while time.monotonic() - started < args.timeout:
            queue.reconcile()
            done = query(
                bind,
                "SELECT count(*) FROM fleet.jobs WHERE stage = 'repository_scan' "
                "AND state = 'succeeded'",
            )[0][0]
            if done == len(FIXTURES):
                break
            time.sleep(1)
        elapsed = round(time.monotonic() - started, 1)
        second.send_signal(signal.SIGTERM)
        second.wait(60)
        results = {}
        for fixture, scan_id in scans.items():
            rows = query(
                bind,
                "SELECT r.result_id, a.owner, a.generation FROM fleet.results r JOIN fleet.jobs j "
                "ON j.job_id = r.job_id JOIN fleet.attempts a ON a.attempt_id = r.attempt_id "
                "WHERE j.scan_id = :s AND j.stage = 'repository_scan'",
                s=scan_id,
            )
            coverage = dict(
                query(
                    bind,
                    "SELECT c.profile_id, c.outcome FROM fleet.coverage c JOIN fleet.results r "
                    "ON r.result_id = c.result_id JOIN fleet.jobs j ON j.job_id = r.job_id "
                    "WHERE j.scan_id = :s AND j.stage = 'repository_scan'",
                    s=scan_id,
                )
            )
            report = query(
                bind,
                "SELECT object_key FROM fleet.artifacts WHERE scan_id = :s "
                "AND path = 'java-default/report.json'",
                s=scan_id,
            )
            candidates = None
            if report:
                data = (output / "objects" / report[0].object_key).read_bytes()
                candidates = len(json.loads(data)["candidates"])
            results[fixture] = {
                "accepted": [tuple(r)[1:] for r in rows],
                "coverage": coverage,
                "java_default_candidates": candidates,
            }
        killed_owner = None
        if killed is not None:
            killed_owner = query(
                bind,
                "SELECT a.owner, a.generation FROM fleet.results r JOIN fleet.attempts a "
                "ON a.attempt_id = r.attempt_id WHERE r.job_id = :j",
                j=killed["job_id"],
            )
        cases["killed_job_finished_by_other_worker"] = bool(killed_owner) and (
            killed_owner[0].owner == survivor and killed_owner[0].generation >= 2
        )
        cases["one_result_per_scan"] = all(len(r["accepted"]) == 1 for r in results.values())
        cases["exact_candidate_counts"] = all(
            results[f]["java_default_candidates"] == count for f, count in FIXTURES.items()
        )
        cases["coverage_complete"] = all(
            r["coverage"]
            == {
                "java/default": "completed",
                "java/java-spring-file-path-v1": "completed",
                "python/default": "skipped",
            }
            for r in results.values()
        )
        cases["no_attempt_left_open"] = (
            query(bind, "SELECT count(*) FROM fleet.attempts WHERE finished_at IS NULL")[0][0] == 0
        )
        # The killed worker keeps its scratch, as a deleted pod would; the survivor wipes its own.
        cases["survivor_scratch_wiped"] = not any((output / f"scratch-{survivor}").glob("att-*"))
        report = {
            "schema_version": "1",
            "report_kind": "fleet_f05_local_loop",
            "backend": "local-development",
            "elapsed_seconds": elapsed,
            "killed": killed,
            "results": results,
            "cases": cases,
            "passed": all(cases.values()),
        }
    finally:
        for process in workers:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
        bind.dispose()
        with admin.connect() as c:
            c.execute(text(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
        admin.dispose()
    (output / "acceptance.json").write_text(json.dumps(report, indent=2, default=str))
    print(json.dumps(report, indent=2, default=str))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
