# Fleet F05 — Private repository runner and local fleet loop

Plan: [distributed fleet implementation plan](../plans/distributed-fleet-implementation-plan.md),
slice F05. Date: 28 November 2026. Baseline: `1276702` (F04). Status: a worker claims a job,
stages verified inputs, runs one attempt in a private workspace with a private SQLite state,
renews its lease on its own thread, reports progress and logs, uploads and publishes. Two
worker processes, real Joern 4.0.625 and real PostgreSQL 17.6 pass on one host, with one worker
killed by SIGKILL during a scan. **This was the development (local) backend. The container
backend is built and its arguments are tested, but no attempt has run in a container.**
Model use stays disabled until F09.

## What was added

- `src/veriflow/fleet/runner.py` — the child process (`python -I -m veriflow.fleet.runner
  WORKSPACE`). It has no database, object store or credentials. It reads `request.json` and
  writes `result.json` or `failure.json`.
  - Acquisition supports `retained` sources only (development archives under a worker
    directory). The archive is read through `open_scoped_source` (no links, no traversal),
    with a size limit. It writes `source.<ext>` and `receipt.json`. Git and GCS integrations
    give `input_rejected/integration_not_available` until F07.
  - Repository scan checks the staged archive SHA-256 again. It builds a one-row intake and
    calls the existing `run_pipeline` with a private `Store` in the workspace. It then maps the
    repository summary to an outcome for every pinned profile and lists the exported report
    files. A failure in preflight or import gives `input_rejected`. "No recognized source
    language" gives a result in which every profile is `skipped`. Other failures give
    `tool_failed`.
- `src/veriflow/csv_pipeline.py` — two options. The CSV defaults do not change.
  - `advisory=False`: no triage, and the advisory config may be `None`.
  - `profiles`: a filter of profile IDs on the automatic plan.
  - In `pipeline_summary.py`, a discovery-only run reports untriaged candidates as a coverage
    gap, not as a problem. The summary also gets `advisory: enabled | disabled_by_policy`.
- `src/veriflow/fleet/backends.py`:
  - `LocalBackend` (development only, `qualified_for_untrusted_source = False`). It starts a
    new process group with only `PATH`, `LANG`, `LC_ALL`, `JAVA_HOME` and `TZ` from the
    environment. `HOME` and `TMPDIR` are in the workspace. `stop` sends TERM to the group and,
    after the grace period, KILL.
  - `ContainerBackend` — `run --rm --network none --read-only --cap-drop ALL
    --security-opt no-new-privileges --pids-limit 512`, CPU and memory from the resource
    class, user `1001:0`, one workspace volume. No engine socket is mounted.
- `src/veriflow/fleet/worker.py` — `Worker.run_once`, `run` and `drain`:
  - The heartbeat thread runs every `lease/3` s. A refused heartbeat, or no successful
    heartbeat for almost the lease time, marks the attempt lost. A `cancel_requested` answer
    marks it cancelled.
  - Inputs are read only through F04 input grants and their verified streams.
  - Stop conditions are lost authority, cancel, the policy's overall deadline, and the end of
    the drain grace period. Each stops the runner group. Except for lost authority, each also
    closes the attempt with `cancelled`, `deadline_exceeded` or `internal/worker_draining`.
    After lost authority, nothing is published and no further write is made.
  - After the runner exits 0, every result file is uploaded under the attempt prefix, the
    manifest is built from the claim (never from the runner's own IDs) and published through
    `Publisher`. Workspaces are wiped after the attempt, unless `keep_failed_workspaces` is set.
  - Progress comes from the pipeline's own JSON step events (`pipeline.log`), not from scanner
    text. The steps map to phases: verify and import to `acquire_verify`, `select`, `scan
    <lang>/<profile>` with the profile count after selection, triage to `model`, export to
    `publish`.
  - Logs are safe structured messages: the step, the status and a fixed list of count and state
    fields. Error text, paths and source are not copied. Messages are cut at 8 KiB. Chunks of
    at most 200 entries and 256 KiB are uploaded as objects and registered.
- `QueueService`:
  - `progress` accepts an increasing sequence for the live attempt. The same sequence with the
    same content is a duplicate; other content, a lower sequence or another generation is
    rejected; the projection never moves backwards. A change of phase, state or profile is
    written at once as an `attempt_milestones` row. A counter-only change is written at most
    once in 5 s. Server time is used for freshness.
  - `log_chunk` registers a verified chunk object at the attempt's own key. A retry is a no-op;
    different bytes are a conflict.
  - `heartbeat` records `last_heartbeat_at`.
  - The required profile set is pinned on the scan when acquisition is accepted (or at creation
    for a scan input). The scan manifest must name exactly that set.
  - `expected_profiles(policy)` gives the set.
- Migration `f0005`: `attempts.last_heartbeat_at`, `progress_snapshots.last_digest`, and
  `attempt_milestones`. The F04 orphan report now also counts log chunk objects as referenced.
- CLI: `veriflow fleet worker --config … --owner … --workspace … [--backend local|container]
  [--joern-home …] [--image …] [--resource-class …] [--retained-root … --retained-integration
  …] [--max-jobs N]`. The local backend is refused in the production profile. SIGTERM and
  SIGINT drain.
- `scripts/validate_fleet_loop.py` — the host acceptance below.

## Acceptance (host, development backend)

`VERIFLOW_FLEET_TEST_DATABASE_URL=… uv run python scripts/validate_fleet_loop.py
work/fleet-f05-acceptance-N --joern-home work/joern-v4.0.625/joern-cli`. The script:

- creates a throw-away database and two scans: the Java `vulnerable` and `fixed` fixtures,
  through retained acquisition, with the policy profiles `java/default`,
  `java/java-spring-file-path-v1` and `python/default`
- starts `worker-a` and `worker-b` together as `veriflow fleet worker` processes (lease 10 s)
- SIGKILLs the first worker whose repository scan reaches the scan phase, together with its
  runner group
- reconciles until both scans succeed

Runs 4 and 5 passed (about 30 s each). Both workers claimed work. The killed job finished on the
other worker as generation 2. There was one accepted result per scan. The `java/default` report
holds exactly 1 candidate for `vulnerable` and 0 for `fixed`. Coverage is completed, completed
and skipped (`language_not_detected`). No attempt was left open, and the survivor wiped its
scratch. The killed worker's scratch stays, as a deleted pod's would. Run 3 failed only its
scratch check: the check named the wrong worker's directory. I fixed the check, not the worker.

## Commands and results

With the local test service and `VERIFLOW_FLEET_REQUIRE_POSTGRES=1`:

- `uv run pytest tests/fleet` → 177 passed, 1 skipped (the live GCS test).
- `uv run pytest tests/fleet/test_worker.py`, 3 runs → all passed each time, with unhandled
  thread exceptions treated as errors.
- `uv run pytest` → 2188 passed, 2 skipped (the live GCS and GitHub tests).
- `uv run ruff check .`, `uv run ruff format --check .`, `uv lock --check`.

New tests:

- `tests/fleet/test_worker.py` — 18 tests. 15 run on real PostgreSQL. In them, the acquisition
  uses the real runner in a thread, and the scan uses a scripted runner: unit tests never start
  Joern. They cover:
  - acquire, scan and publish, with milestones, a log chunk and a wiped workspace
  - unknown integration, and runner failure categories
  - a lost lease, cancellation and the deadline: each stops the runner
  - heartbeats while the runner is silent, and drain with abandonment
  - a job left by a dead worker and finished by another
  - progress: order, duplicates and conflicts, another generation, clock skew, coalescing, and
    progress after the terminal result
  - local backend group kill and its environment, container arguments, and the log message
    rules
- `tests/fleet/test_runner.py` — 14 tests, no database:
  - retained acquisition and 7 refusals (size, empty, link, missing, other integration, git,
    archive type)
  - a bad request, model use, and changed input bytes
  - the coverage mapping, the report file filter, the expected profile set, and the
    discovery-only summary

## Review findings

- **Fixed:** strict models refused plain strings for enum fields in the runner and in progress
  validation. They are now built with non-strict validation.
- **Fixed:** Joern attempts always end `partial`, because each profile's discovery is bounded.
  The first coverage mapping therefore marked every profile failed. A `scanned` profile is now
  `completed`.
- **Fixed:** the F03 test manifests now name the pinned profile set.
- Open: the repository classification comes from the policy's first classification. The claim
  does not carry the submission row's classification yet (F06 submission).
- Open: the live monitoring snapshot (`MonitoringSnapshot`) is not assembled yet. Its durable
  inputs are recorded now: milestones, the progress snapshot, heartbeat time, log chunks and
  events. F06 builds the snapshot together with its route.
- Open: a worker that crashes keeps its scratch. Nothing removes old workspaces on restart yet.
- Not done: a container backend run (it needs a runner image with the fleet code), and HTTP
  transport for workers (F06). Resource samples are reported as unavailable.

## Non-claims

- The local backend does not isolate source. It is for synthetic fixtures only.
- Two processes on one host are not a cluster. No cross-pod stage resume exists: a failed
  repository job restarts from its input.
- Results are discovery candidates, never verdicts. Advisory triage is disabled in fleet mode.

## Next step

F06 — authenticated API, CLI, initial UI and versioned policies. That includes the monitoring
snapshot and the HTTP worker transport.
