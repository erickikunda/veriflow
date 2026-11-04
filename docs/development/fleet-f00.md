# Fleet F00 — Baseline and measurement contract

Plan: [distributed fleet implementation plan](../plans/distributed-fleet-implementation-plan.md),
slice F00. Date: 4 November 2026. Status: delivered locally on a fixture corpus. No fleet
service, queue, database or UI exists yet; those start in F01.

## Baseline

- Commit `8540f44` on `main`, plus a working tree with untracked files.
- **Finding: `8540f44` alone does not import.** Tracked `joern.py` imports `joern_cpg`, and
  tracked `cli.py`, `pipeline_summary.py` and two tracked tests import `pipeline_timing`. Both
  modules are untracked, with their tests (`test_joern_cpg.py`, `test_pipeline_timing.py`,
  `test_joern_stage.py`, `test_concurrent_triage.py`, `test_verification_scope.py`). In a clean
  checkout of `8540f44`, `import veriflow.joern` fails with
  `ImportError: cannot import name 'joern_cpg'`, and the F00 module itself imports
  `pipeline_timing` and `joern_cpg`. **Resolved for review:** the seven Slice 165 files are
  staged with F00, so the staged index is self-contained. They must be committed before or with
  F00, never after it.
- With the working tree as found: `uv run pytest` → 1554 passed, 1 warning (89.6 s).
  `uv run ruff check .` and `uv run ruff format --check .` pass.
- The untracked modules were read before reuse. `pipeline_timing.from_log` totals finished
  steps by stage and counts malformed lines; `joern_cpg` keys a shared CPG by every frontend
  input and the tool fingerprint. F00 uses `from_log` and `tool_fingerprint` only.
- Container image identities: no `veriflow:*` image exists on this host. Measurements record
  `container_image: null`. Image-based measurement is an F12/F14 step.

## What was added

- `src/veriflow/fleet/measurement.py` — benchmark manifest contract and measured runs.
- `scripts/measure_fleet.py` — host entry point:

  ```sh
  uv run python scripts/measure_fleet.py --manifest PATH --output NEW_DIR \
      --input-root DIR --joern-home DIR [--no-warm] [--timeout-seconds N] \
      [--deadline-hours H ...] [--target-per-day N] [--remove-state]
  ```

- `examples/fleet-benchmark-manifest.json` — synthetic manifest example.
- `tests/fixtures/fleet/report-field-baseline.json` — summary fields fleet views must keep.
- `tests/fixtures/fleet/operator-journeys.json` — synthetic roles and operator journeys.
- `tests/test_fleet_measurement.py` (38 tests), `tests/test_fleet_baseline.py` (4 tests).

### Benchmark manifest (`schema_version` 1, `manifest_kind` `fleet_benchmark`)

| Field | Rule |
|---|---|
| `corpus` | `fixture` or `representative`; a fixture estimate is labelled as such |
| `repo_id` | Safe name; unique ignoring case; at most 1,000 rows |
| `source` | `archive`: relative `source_uri` under the input root plus pinned `archive_sha256`. `git`: `https://` URL without credentials plus a 40-hex `commit` |
| `languages`, `size_class` | Declared languages; `small`/`medium`/`large`/`xlarge` |
| `expected_profiles` | `language/profile` list or `null`; compared with the profiles that ran |
| `model_policy` | `off`/`advisory`/`discovery`/`both` |
| `classification`, `owner` | Passed to intake |

Unknown fields, unknown schema versions, absolute or `..` paths, short hashes and plain HTTP
URLs are rejected. Error text names the field and error type only, never the value.

### Measured run

For each archive row, the command checks the archive SHA-256 against the pin, then runs
`veriflow run-pipeline-from-csv` as a child process in a new state directory (**cold**), and
again on the same state directory (**warm**, unless `--no-warm`). Each record has:

- wall, CPU user and CPU system seconds (`wait4` rusage of the child and every descendant it
  waited for, which includes the Joern JVMs);
- `peak_rss_bytes_largest_process` — the largest single process, **not** a sum;
- state-directory bytes, sampled every 5 s (peak) and at the end, and final CPG bytes;
- input archive bytes and output bytes;
- stage totals from `pipeline.log`, per-profile seconds/action/status, retry events, provider
  calls, coverage counts, candidates, and the expected-profile difference;
- an `unavailable` map that names what was not measured.

Not measured, and named so: Git rows (acquisition is not in F00), rows with a model policy
other than `off` (model use is F09), JVM temporary files outside the state directory, and the
summed memory of concurrent processes. `TMPDIR` points into the state directory so temporary
files that respect it are counted.

The advisory step uses a generated replay config (zero rates, only the row's classification
allowed) and a fixed abstain reply: no provider call and no live model. Every other option
keeps its current CSV pipeline default. The output records this explicitly; fleet policy does
not inherit these defaults (F01).

The child runs in its own session, so neither a timeout nor an operator interrupt reaches it by
itself. One `stop` routine handles both: SIGINT to the process group (the pipeline then kills
its Joern session and records the failed stage), SIGKILL after 60 s, then a bounded 30 s wait for
the reap. A second Ctrl-C during the grace period still reaches the SIGKILL. A timeout gives the
record state `timed_out`; an operator interrupt stops the child and then re-raises, so no
`measurements.json` is written. Completion is tracked with a `threading.Event` set by the
reaper thread, not `Thread.join`/`is_alive`: a join interrupted by KeyboardInterrupt left
`is_alive()` wrongly `False`, so the first fix skipped the SIGKILL (found by the new test).

### Capacity estimate

`capacity_estimate` uses only cold runs that did the required scan work. Each cold record gets
`estimate_exclusions`, empty when it is used. The reasons are `run_did_not_finish` (timeout,
non-zero exit), `pipeline_failed` (status not `completed`/`partial`, or a recorded failure),
`profiles_not_scanned` (any scope, scan or scan-failed profile), `no_profile_scanned`, and
`expected_profiles_missing`. Status `partial` alone is not a reason: unsupported languages,
ungated profiles and triage gaps are ordinary bounded coverage, and those runs are used.
Excluded runs are counted in `excluded_by_reason`, and their wall time is reported apart under
`incomplete_runs`; they never feed the worker numbers. It reports mean/p50/p95/max wall seconds and, per deadline window, the concurrent workers needed
for `--target-per-day` (`ceil(target × seconds / window)`, from the mean and from p95). Its
`limits` always state that it is arithmetic on sequential single-host runs, that memory is the
largest single process, that fixture timings do not represent real repositories, and that fewer
than 50 repositories is not the representative corpus. When runs are excluded, a limit says so.

### Daily arrival patterns

The estimate takes the deadline window as input, so each pattern is one `--deadline-hours`:

| Pattern | Window | Meaning |
|---|---|---|
| Uniform | 24 h | Requests arrive evenly; each must finish within the day |
| Nightly batch | 8 h | All rows submitted at once; results needed by the working day |
| Burst | operator-set (for example 4 h) | A webhook or CSV burst with a short deadline |

Queue wait, retries and acquisition are not in this arithmetic; F14 measures them.

### Acceptance inputs for later slices

- `report-field-baseline.json` records every top-level field of the repository and run
  summaries, and the coverage-honesty values (`verified_finding_count: null`,
  `security_verdict: not_adjudicated`, status values, fields that must stay visible). A test
  fails if a recorded field disappears.
- `operator-journeys.json` records ten synthetic principals over two tenants (viewer,
  operator, policy administrator, scheduler, budget administrator, fleet administrator, source
  reader, auditor, second-tenant operator, worker service) and ten journeys with their owning
  slice and expected outcome. Tests check that journeys use declared roles, that the worker
  identity has no user capability, and that the fleet administrator preset has no source,
  budget-write or submit capability.

## Commands and results

- `uv run pytest tests/test_fleet_measurement.py tests/test_fleet_baseline.py` → 42 passed.
- Staged index exported with `git checkout-index -a` into an empty directory, then
  `uv sync --locked`, `import veriflow.fleet.measurement, veriflow.joern, veriflow.cli`,
  `uv run pytest` → 1596 passed, 1 warning (90.6 s); ruff check and format pass there.
- `uv run ruff check .` and `uv run ruff format --check .` → pass.
- Real fixture measurement (local Joern 4.0.625 on macOS arm64, 10 CPUs):
  `work/fleet-f00-run2/measurements.json` (gitignored). After the review fixes,
  `work/fleet-f00-run3` repeated it: same states and candidate counts, cold mean 13.8 s, all 4
  cold runs eligible, `excluded_by_reason` empty. Four fixture archives built from
  `tests/fixtures`: `joern-flask/vulnerable`, `joern-flask/fixed`, `joern-java-shell/vulnerable`,
  `joern-go-http/vulnerable`. All 8 records (4 cold, 4 warm) are `measured`, exit 0, pipeline
  status `completed`; 0 retries; 0 provider calls.

  | Repository | Profiles | Cold wall s | Cold CPU s | Largest process | Warm wall s | Candidates |
  |---|---|---|---|---|---|---|
  | flask-vulnerable | 4 | 13.9 | 35.5 | 441 MiB | 0.36 | 1 |
  | flask-fixed | 4 | 13.3 | 37.4 | 427 MiB | 0.33 | 0 |
  | java-shell-vulnerable | 6 | 23.0 | 52.4 | 443 MiB | 0.34 | 1 |
  | go-http-vulnerable | 1 | 4.2 | 9.8 | 434 MiB | 0.31 | 1 |

  Warm runs reuse the import and every attempt (`action: reused`), so they measure the
  unchanged-input path only. Vulnerable/fixed candidate counts match the fixtures (1 and 0),
  so detection behaviour on these cases is unchanged. Every Joern attempt reports
  `analysis_status: partial`, as before this slice. CPU time is about 2.5× wall time
  (multithreaded JVM). Sampled peak state size was about 1 MiB.

  Capacity estimate (fixture corpus, arithmetic only): mean 13.6 s, p95 23.0 s per cold run →
  1 worker for 1,000/day in 24 h or 8 h. **This is not a capacity claim.** Fixtures are a few
  files each; real repositories are larger by orders of magnitude, and the estimate states that.

## Review findings

- **Fixed:** the first real run failed every row in 0.2 s with
  `Local storage operation failed`. Cause: relative `--output` and `--joern-home` paths, while
  the child runs with its run directory as working directory. `measure` now makes them
  absolute; a test runs with relative paths.
- Security: manifest errors do not echo values (tested with a credential-shaped URL); the
  records hold no source text and no absolute paths (tested); archive paths are resolved and
  must stay under the input root, and a symlink that leaves it is refused (tested).
- Process safety: the child runs in its own session; on timeout it is interrupted, then killed.
  A Joern JVM in its own session is killed by the pipeline's interrupt handler; after SIGKILL of
  the pipeline itself, an orphan JVM is possible. This is a host-measurement limitation, not
  fleet worker behaviour (F05 owns child process supervision).
- **Fixed after owner review (P1):** the staged F00 code imported untracked files; the Slice 165
  prerequisites are now staged and the exported index passes (see above).
- **Fixed after owner review (P2):** Ctrl-C left the measurement child running. Tests now
  interrupt `execute` with a real SIGINT, separately from the timeout test, for a child that
  exits on SIGINT and for one that ignores it (SIGKILL path). Both check that a grandchild in
  the group is gone and that the stop is bounded.
- **Fixed after owner review (P2):** the estimate used runs that scanned nothing. Tests cover
  the reviewer's case (0 scanned, 12 not scanned → no estimate), one failed profile, a missing
  expected profile, a failed and a timed-out run, and a partial run with ordinary gaps that
  stays in the estimate.
- Unresolved: the disk sampler can miss a peak between samples; it reports the sample count.

## Non-claims

- No number here is fleet throughput or a capacity claim. Fixture repositories are tiny; their
  timings do not predict real repositories.
- The representative corpus of about 50 repositories was not available. It remains an explicit
  F14 prerequisite, together with the profile policy for it.
- Nothing here measures detection quality, coverage quality, or model cost.

## Next step

F01 — fleet configuration and versioned contracts, after the owner commits the staged Slice 165
prerequisites and F00.
