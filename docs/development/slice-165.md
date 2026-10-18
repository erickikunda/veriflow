# Slice 165 — CSV pipeline execution time (Phases 0–4 delivered)

## Problem

On OpenShift, one `run-pipeline-from-csv` run over a large repository took more than 10 hours.
Each Joern profile found about 100 candidates. The run was on a fork; its log was not read for
this note, so the ranking below comes from the code, not from a measurement.

## Where the time goes (from the code)

1. **Triage is one provider call at a time.** `csv_pipeline.triage_candidates` loops over the
   candidates, and `triage.triage` holds `exclusive_worker` across `adapter.invoke`, so two calls
   can never overlap. 19 profiles × 100 candidates × 10–20 s is 5–10 hours.
2. **The full snapshot is hashed again and again.** `ArtifactStore.verify` hashes the archive,
   walks the tree and hashes every file. `verified_source` calls it; `build_bundle` calls it two
   times per candidate, `joern.discover` two times per profile and `joern_pipeline.scan_run` one
   more time. On a PVC this is seconds per call.
3. **Every profile builds its own CPG.** `joern.discover` copies the source and runs the
   frontend for each profile, although the input and the frontend are the same for all profiles
   of one language (6 builds for Java, 5 for Python, 4 for C#, JavaScript and TypeScript).
4. **The JVM heap is fixed at 2 GB** (`-J-Xmx2g`). A large CPG build can spend much time in GC.

## Phases

Each phase is delivered and verified by itself; this note is updated as each one lands.

- [x] **Phase 0 — Measure.** Delivered; see below.
- [x] **Phase 1 — Verify once per profile triage.** Delivered; see below.
- [x] **Phase 2 — One CPG per snapshot and language.** Delivered; see below.
- [x] **Phase 3 — Concurrent triage.** Delivered; see below.
- [x] **Phase 4 — Overlap scan and triage.** Delivered; see below.

## Phase 0 — what was added

- `pipeline_timing.py`: `by_stage` totals step `duration_seconds` by the first word of the
  step name, slowest first; `merge` adds several; `from_log` reads `pipeline.log` lines, uses
  only finished steps, and counts malformed lines instead of raising.
- Every repository summary and the run summary have `time_by_stage`, also rendered as a "Time
  by stage" table in Markdown and HTML.
- Each triaged profile records `triage.timing`: `bundle_seconds`, `triage_call_seconds` (the
  whole `triage()` call, provider included) and `provider_seconds`, which `CountingAdapter` now
  measures around `invoke`. The triage step log line carries the same values.
- Each Joern attempt report records `stage_seconds` for `source_copy`, `query_load`,
  `prepare`, `analyze` and `normalize_and_verify`. A failed stage keeps its time until the
  failure; later stages are absent.
- `veriflow pipeline-timing LOG` totals an existing log, for example one copied out of a pod
  with `oc cp`. It reads only that file and does not touch the state directory.

### Verification

- `uv run pytest`: 1448 passed; `ruff check .` clean. New tests: stage naming, totals and
  order, merge, a log with started/retry events, a blank line and a truncated last line; the CLI
  reads a log without creating the state directory and fails cleanly on a missing file. The
  end-to-end pipeline test checks `time_by_stage`, the triage timing keys, that provider time
  is not above triage-call time, that `pipeline-timing` over the real log agrees with the run
  summary step counts, and the rendered table. The Joern discovery test checks the stage keys
  for success and for a failure at `prepare`, for seven languages.

### Phase 0 non-claims

- Nothing got faster. Phase 0 only measures.
- Timing is wall-clock elapsed time on whatever machine ran the step; it is not CPU time and
  is not comparable across pods with different limits.
- The fork that ran on OpenShift was not inspected; its log has not been totalled yet.

## Phase 1 — what was added

Every source byte that goes into a bundle was already hashed against the manifest when it was
read (`read_evidence`, the bundle snippet reader, the LLM bundle reader and the Joern native
gate; `bind_location` reads no file). The two full `verify` calls in each `build_bundle` only
added a check of the files that the bundle does not use. Phase 1 moves that check to the
profile boundary:

- `indexing.verification_scope()`: inside it, `verified_source` does a full `verify` for a
  snapshot on first use and keeps the manifest and its JSON dump. Later calls reuse them, but
  still compare the database manifest record on every call. On normal exit, each snapshot used
  is fully verified again; a difference raises `VeriFlowError`. After an error, the exit check
  is skipped and the error goes on. A nested scope uses the outer one. The scope is a
  `ContextVar`, so it does not pass to new threads. Phase 3 keeps all source reads on the
  main thread, so it needs no copy.
- `csv_pipeline.triage_profiles` puts each profile's triage loop in a scope. A changed snapshot
  at the end marks that profile's triage `failed` with the digest error, and the repository
  `partial`.

The guarantee is now: in pipeline triage, the full snapshot is checked once before and once
after each profile; every file quoted in a bundle is checked when it is read. A change to a
quoted file fails that bundle at once. A change to any other file is found at the end of the
profile, after its bundles and calls were stored. Each of those bundles still holds only bytes
that matched the manifest.

Measured on a local SSD (synthetic snapshot, 20,000 files, 200 MB): one full `verify` takes
1.33 s. 200 `verified_source` calls take about 267 s without the scope and 4.0 s in one scope
(2.7 s of that is the two full checks). One profile with 100 candidates made 200 full checks
before this change. A PVC is probably slower than this local disk.

### Phase 1 verification

- `uv run pytest`: 1459 passed; `ruff check .` clean. New tests: outside a scope every call
  verifies; in a scope, five calls verify once, and once more at exit; a nested scope adds
  nothing; an unused scope verifies nothing; a change to an unread file fails at exit; a change
  to a read file fails `source_evidence` at once; an error skips the exit check and clears the
  scope; the database manifest is still compared on a cache hit; a new thread verifies again.
  In the pipeline, three candidates of one profile give per-bundle full checks `[1, 0, 0]` and
  two full checks for the whole triage stage (before: two per bundle); a file changed during
  triage fails that profile's triage with the digest error.

### Phase 1 non-claims

- Only CSV pipeline triage uses the scope. Joern scans (three full checks per profile),
  `scan-run` advisory, `triage-attempt`, LLM discovery and every other command are unchanged.
  `batch_triage` was left out because it reports errors as result rows.
- A change to an unquoted file is found later than before: at the end of the profile, not
  after the next bundle.
- The pod gain was not measured. The 200 MB number is from a local SSD.

## Phase 3 — what was added

The design keeps every database write, bundle and gate on the main thread, in fingerprint
order. Worker threads only wait for `adapter.invoke`. There is no SQLite access from threads,
no in-process lock, and the Phase 1 verification scope still applies.

- `triage.triage()` is now `_prepare` → invoke → `_finish`, all under one worker lock as
  before; its results, its sweep of `running` rows and its idempotency are unchanged.
- `prepare_triage` reserves one request under the worker lock and returns a `PendingTriage`
  (or a final result when no provider call is due). It does not sweep, because other rows may
  be in flight. `finish_triage` records the outcome under the worker lock. `mark_interrupted`
  is the sweep alone.
- `csv_pipeline.triage_candidates` uses a `ThreadPoolExecutor` of `triage_concurrency` threads
  and keeps at most that many calls in flight. Completed calls are recorded in fingerprint
  order within each batch. After a breaker trip or a run-stop state, no new call starts; calls
  in flight still finish and are recorded. `triage_profiles` runs `mark_interrupted` once
  before the first profile.
- Reservations are still made one at a time, and pending rows already hold their reservation,
  so the budget and the request cap count calls in flight.
- HTTP 429: the provider child exits 75 for an HTTP 429 and 1 for every other failure, still
  with no output. `LiveAdapter.invoke` raises `RateLimited` (a `VeriFlowError`) for exit 75.
  `send` retries it after 5, 10, 20 and 40 s; then `_finish` stores `rate_limited`, charges 0
  and releases the reservation. A 429 neither trips nor resets the breaker. `request_key`
  starts a new generation after `rate_limited`, so a rerun sends it again with no flag.
  `rate_limited` counts as no model answer in summaries. A timeout or any other failure stays
  `unknown`, with no retry.
- `CountingAdapter` counts under a lock. `triage.timing` is now summed per candidate:
  `triage_call_seconds` is local work plus provider time, and with concurrency both can be
  larger than the stage's wall time.
- `--triage-concurrency N` (1–32, default 1) on `run-pipeline-from-csv`, and the same option on
  `scripts/render_ocp_pipeline.py`, which passes it only when it is above 1.

Measured with a test adapter that waits 0.5 s per call, 8 candidates of one profile: triage
wall time 4.33 s at concurrency 1 and 0.67 s at concurrency 8, with the same states (7
`advisory_unverified`, 1 `evidence_rejected`).

### Phase 3 verification

- `uv run pytest`: 1477 passed; `ruff check .` clean.
- `tests/test_concurrent_triage.py`: prepare + finish store the same result as `triage()`;
  the worker lock is free while a call is pending; prepare leaves other running rows, and
  `mark_interrupted` sweeps them; a plain `triage()` still sweeps; pending reservations count
  against the budget; `RateLimited` stores `rate_limited` with charge 0; other errors stay
  `unknown` with the reservation; exit 75 maps to `RateLimited` and exit 1 does not; the real
  child process against a local server exits 75 for 429 and 1 for 500 and 401, with no output.
- `tests/test_csv_pipeline.py`: three calls overlap (a barrier that only opens with three in
  flight); concurrency 1 and 4 give the same states, advisories and ledger order over six
  candidates; a 429 twice, then success, waits 5 and 10 s; a lasting 429 makes five calls,
  stores `rate_limited` with no charge, does not trip a breaker set to 1, and the next run
  sends it again; with eight failing candidates at concurrency 3, the breaker stops new calls
  after 3 to 5; a row left `running` is marked `unknown` and not sent again; the CLI default
  is 1, 8 is passed, and 0 and 33 are refused. The three concurrency tests passed five
  repeated runs.
- `tests/test_render_ocp_pipeline.py`: the option is passed only above 1, and 0, 33 and a
  string are refused.

### Phase 3 non-claims

- No live provider was called. The real provider rate limits and the gain on the pod are not
  measured. A higher concurrency can cause more 429s; the retry waits at most 75 s per call.
- Only HTTP 429 is treated as not processed. Anthropic 529 (overloaded) and every other status
  stay `unknown`.
- LLM discovery, `scan-run` advisory, `triage-attempt` and the `triage` command stay
  sequential.
- `provider_seconds` and `triage_call_seconds` are sums; with concurrency they are not wall
  time.

## Review fixes

An adversarial review (my own pass plus a `/code-review high` run) found these problems in
Phases 0, 1 and 3. Each one is fixed and has a test; the first two were reproduced first.

1. **The breaker could reopen.** A late success from a call in flight reset the count, so the
   run reported `provider_unavailable: false` and the next profile sent traffic again.
   `ProviderBreaker` now stays tripped and records `reason`.
2. **A lasting 429 had no limit.** Eight candidates made 40 calls and 600 s of backoff, and the
   run never stopped (an OpenAI quota error is also a 429). Three calls in a row still refused
   after their retries now stop the run with `provider_rate_limited`. A 429 neither resets nor
   adds to the `unknown` count. The run result and summary have `provider_stop_reason`.
3. **A paid answer could be dropped.** `finish_triage` failed after about 30 s if another
   local worker held the lock. It now waits up to `FINISH_LOCK_WAIT` (3600 s);
   `exclusive_worker` takes an optional `wait_seconds`.
4. **Metered concurrency stopped early.** Reservations in flight filled the budget, so a run
   could store `budget_exhausted` with most of the budget unused. `prepare_triage(defer=True)`
   now returns `DEFERRED` and stores nothing when the budget is full and calls are in flight;
   the pipeline waits for them, then decides again without deferral.
5. **A failed sweep failed the repository.** The sweep is now the logged step `triage sweep`;
   a failure is logged and triage goes on (a row still `running` is reused, not sent again).
6. **429 in LLM discovery was `unknown`.** The discovery child now also exits 75 for a 429.
   Discovery uses the shared `models.retry_rate_limited`, stores `rate_limited` with charge 0,
   and the pipeline's `discovery_key` adds `:r1`, `:r2` … after a `rate_limited` call, so a
   rerun sends it again. Generation 0 keeps the old key, so stored discovery calls still match.
7. **Another process could sweep calls in flight.** The pipeline holds `inflight.lock`
   (`calls_in_flight`) for the triage stage; a plain `triage()` sweeps only when
   `calls_may_be_in_flight` is false. The OS frees the lock if the pipeline dies.
8. **429 rows used the request cap.** `counted_requests` leaves `rate_limited` rows out, in the
   cap check of triage and discovery and in the ledger's `request_count`.
9. **Ollama queued concurrent calls into timeouts.** The renderer sets `OLLAMA_NUM_PARALLEL`
   on the sidecar to the triage concurrency.
10. **`pipeline-timing` raised on wrong types.** A finished step needs a string step, a
    non-negative number (not a bool) of seconds, and a string or null repository; other lines
    are counted in `malformed_lines`.
11. **An error lost the calls in flight.** The triage loop now always waits for and records
    them in a `finally`, also after `KeyboardInterrupt`.
12. **Timing values did not compare.** `pipeline-timing` keeps run-level steps in `run_steps`;
    the guide states which steps each total includes and that `triage_call_seconds` changed
    meaning in Phase 3.
13. **429 retries were silent.** Each retry is logged as `rate_limited_retry` with its attempt
    and wait. `PipelineLog.write` takes a lock, because provider threads now write too.

One finding was disputed and kept: `provider_calls` counts each 429 retry, because each one is
a real HTTP request.

### Review-fix verification

- `uv run pytest`: 1501 passed; `ruff check .` clean; all changed files formatted.
- New tests: the breaker stays tripped and counts 429s apart; a late success in flight does not
  reopen it, and the next repository is not started; a lasting 429 stops the run with
  `provider_rate_limited` within (3 + 1) × 5 calls; 429 retries are logged; finish waits for a
  lock held by another thread and fails at once without a wait; a budget full of calls in
  flight defers with no row, and is decided after they finish; at concurrency 3 a metered run
  defers and gets the same states as concurrency 1, with no `budget_exhausted`; without
  deferral a full budget is stored as before; a failed sweep is logged and the repository
  completes; an interrupt during triage still records the call in flight; `triage()` does not
  sweep while `inflight.lock` is held, and does after; a second holder is refused;
  `rate_limited` rows leave the cap and `request_count` free; `mark_interrupted` returns its
  count; the retry helper waits 5, 10, 20, 40 and then raises; discovery stores
  `rate_limited` with charge 0 and a rerun sends it again under `:r1`; the real discovery child
  exits 75 for 429 and 1 for 503 with no output, and the parent maps both; the Ollama sidecar
  gets `OLLAMA_NUM_PARALLEL`; `pipeline-timing` counts five wrong-type lines and keeps
  run-level steps apart. The 13 timing-sensitive tests passed five repeated runs.

### Review-fix non-claims

- A metered run with a budget that is still too small for one reservation stores
  `budget_exhausted`, and a rerun with a larger budget gets the stored row back, because the
  budget is not part of the request identity. This is older than Slice 165 and is unchanged.
- `inflight.lock` protects against local commands on the same state directory only. It is not
  a distributed lease.
- After a stop, up to N − 1 calls in flight still run; with a 429 stop, each of them can still
  make its five tries.

### Next step

Run one container acceptance suite with `--share-cpg` to confirm the reuse with real Joern,
then run the fork on the pod with `--triage-concurrency 4` (and once with
`--overlap-scan-triage`) and compare the repository wall time and the `prepare` / `analyze`
`stage_seconds` with the 10-hour run.

## Phase 2 — what was added

- `joern_cpg.py`: `cpg_key` hashes what the frontend reads — layout version, Joern version,
  language, frontend, C# repair identity, snapshot, the prepared `(path, sha256)` list and the
  Cargo manifest digest. The query, the profile and the heap are not in it.
- `joern.discover(share_cpg=True)` uses `scans/cpg/<key>/` for the prepared source and
  `cpg.bin`. The CPG is built in place, because a frontend can record absolute paths, and is
  published by writing `cpg.json` last (atomic rename). `open_shared` reuses a published
  directory and deletes an unpublished one, which can only be left by a build that failed or
  died; the caller holds `exclusive_worker`, so no other process builds the same key meanwhile.
  Before `analyze`, a reused CPG must match its recorded digest, and every prepared file and the
  Cargo manifest must match the manifest. After `analyze`, the prepared files are checked as
  before and the CPG digest again. The `prepare.log` of the build is copied into each attempt,
  so diagnostics still read it there. With `share_cpg=False` (every command except the CSV
  pipeline) nothing changes.
- The attempt report records `prepared_input.source_root` and `prepared_input.shared_cpg`
  (`key`, `reused`, `cpg_sha256`, `built_by_attempt`); `prepared_input.path` is the shared CPG.
- `joern_claims.prepared_source` gives the evidence gate the source root the native output
  names. It accepts a recorded root only as `scans/cpg/<shared key>/source` next to the
  attempt's own scans directory, with no symbolic link, and otherwise reports
  `unexpected_source_root`; without a recorded root it uses the attempt's `source` as before.
- `heap_mb` (1024–262144, default 2048) sets `-Xmx` for the frontend, the C# repaired frontend
  (its fixed `-Xmx2g` is replaced) and `joern`; whole gigabytes keep the `2g` spelling. The
  report's `requested_heap_mb_per_jvm` is the real value.
- `run-pipeline-from-csv --share-cpg/--no-share-cpg` (default on) and `--joern-heap-mb`.
  `scripts/render_ocp_pipeline.py --joern-heap-mb N` passes it on and raises the pipeline
  container memory limit to max(8, ⌈1.5 × N / 1024⌉ + 2) GiB, request 2 GiB less;
  `--no-share-cpg` passes on.

For one language with P profiles, the pipeline now makes one frontend build instead of P (Java
6 → 1, Python 5 → 1, C#, JavaScript and TypeScript 4 → 1). Each `analyze` still imports the
CPG and runs its query in its own JVM.

### Phase 2 verification

- `uv run pytest`: 1522 passed; `ruff check .` clean; all changed files formatted.
- `tests/test_joern_cpg.py`: two profiles of one snapshot make one build and two analyses,
  with the same key, digest and path, `reused` false then true, `built_by_attempt` the first
  attempt, no CPG or source in either attempt, and `prepare.log` copied and read by
  diagnostics; without sharing each profile builds in its attempt as before; a changed CPG or
  shared source file fails the next attempt at `prepare`; a CPG changed during `analyze` fails
  at `normalize_and_verify`; a failed build is not published and is built again; a directory
  left without `cpg.json` is cleared and rebuilt; the key changes with each frontend input and
  not with file order; the gate accepts only `scans/cpg/<key>/source` with the recorded key;
  the heap reaches both JVMs and the report (2g, 4g, 1536m), and 1023, 262145, a string and a
  float are refused; the C# frontend's `-Xmx2g` becomes `-Xmx6g`.
- `tests/test_csv_pipeline.py`: two Java profiles make one build with sharing and two without;
  with and without sharing, the reviewed Spring gate gives the same call states and preflight
  (`eligible_for_advisory`, passed). With the gate's source-root lookup broken on purpose, that
  test fails (`insufficient_native_evidence`), so it checks the gate path. CLI defaults and
  ranges; renderer memory 8/6 GiB by default and 14/12 GiB at 8192 MB.
- Test fakes now write the CPG named by `--output`, as a real frontend does, and the
  runtime-profile fake reads source next to the CPG named by `cpgFile`.

### Phase 2 non-claims

- Not run with real Joern. The digest check after `analyze` assumes `importCpg` copies the CPG
  and does not change it; if it does, every reuse fails with "Shared CPG changed during
  analysis", loudly, not with wrong results. A container acceptance run must confirm this.
- That one frontend build serves every query of a language is assumed from the key: the
  frontend reads only the prepared files and its own tooling. A profile hook that changes the
  frontend input would need its own key.
- Shared CPG directories are kept; nothing deletes old ones. Disk use per language falls from
  P CPGs to one, but grows with each new snapshot.
- The pod gain is not measured. The renderer's memory rule is an estimate of JVM overhead.

## Phase 2 review fixes

A second adversarial review found these problems in Phase 2 and in the first review fixes.

1. **The gate used the recorded absolute source path.** A copied or moved state directory then
   failed `prepared_source`. The gate now builds the path from the recorded key under the
   attempt's own scans directory (`joern_cpg.source_for`); the key must be 64 lowercase hex,
   and no part of the path may be a symbolic link. *Correction:* this was claimed as a
   regression, but it is not one in practice. Bundle building already refuses a moved state
   directory with "Unexpected SARIF artifact path", because it compares the recorded absolute
   `raw_sarif_path`; that is older than Slice 165 and is unchanged. A test now records it.
2. **`storage-audit` called shared CPGs `unrecognized`.** It now has a `scans/cpg` area: a key
   named by any attempt report is `referenced`, another key is `unreferenced`, and anything
   else is `unrecognized`. It still deletes nothing.
3. **On reuse, the Flask endpoint audit read the shared source before it was checked.** The
   check of a reused CPG and its source now runs first, in `source_copy`.
4. **A lost `cpg.json` could delete source that older attempts need.** `open_shared` now
   refuses when any attempt recorded a published CPG (`cpg_sha256`) for that key, and keeps
   the directory. Only an unpublished directory with no such reference is deleted.
5. **A changed tool installation reused an old CPG.** The key now includes
   `tool_fingerprint`: path, size and modification time of each file under `<joern>/lib`, and
   under the Rust toolchain's `bin`. Layout is now `"2"`, so no CPG from the first layout is
   reused. This detects a replaced installation; it is not a cryptographic identity.
6. **`provider_unavailable` was also true for a 429 stop.** It is again true only for repeated
   unknown outcomes; `provider_stop_reason` names any stop.

### Phase 2 review-fix verification

- `uv run pytest`: 1527 passed; `ruff check .` clean; all changed files formatted.
- New or changed tests: a changed CPG or shared source fails at `source_copy`; a crashed,
  unreferenced build is cleared and rebuilt; a referenced copy without metadata is kept and
  the scan fails; a new jar under `<joern>/lib` gives a new key and a new build; the gate
  resolves a moved directory from the key, refuses keys that are not 64 lowercase hex and a
  linked key directory; a moved state directory is still refused at bundle building, before
  the gate (the older limitation); `storage-audit` lists referenced, unreferenced and
  unrecognized shared copies and deletes none; a 429 stop gives `provider_unavailable: false`.

### Phase 2 review-fix non-claims

- A moved or copied state directory still cannot be triaged again, because of the older
  `raw_sarif_path` check. Making it work is a separate change to that guard.
- The tool fingerprint uses modification times, so copying the same installation to a new
  image builds once more.

## Third review fixes

The `/code-review high` run that started with the second review found ten more problems. Nine
were fixed; one was disputed again.

1. **A failed shared build lost its log.** `prepare.log` is now copied into the attempt in a
   `finally`, so a failed or timed-out frontend keeps its diagnostics.
2. **A shared copy that failed its check blocked every later scan.** Such a copy, or a
   referenced one without `cpg.json`, is now never used, changed or deleted: the attempt
   builds a private CPG from the verified snapshot, as without sharing, and records
   `prepared_input.shared_cpg_rejected` with the key and reason. The gate then uses the
   attempt's own source, because `shared_cpg` is absent.
3. **Deferral wait was counted twice.** On the `DEFERRED` path, the wait for calls in flight is
   left out of the candidate's local time; settling already counts itself.
4. **Disputed: `provider_calls` counts each 429 retry.** Each is a real HTTP request. The
   guide now says that `provider_calls` and the ledger's `request_count` can differ.
5. **`scan_run(discovery_profile="auto")` dropped `share_cpg` and `heap_mb`.** `scan_selected`
   now takes and passes both.
6. **The tool fingerprint missed the frontends and the JDK.** It now covers the Joern
   launchers, `lib/` and `frontends/`, the Rust `bin`, and the JDK path and `release` file.
   Layout is now `"3"`.
7. **A sweep's probe could make the pipeline's `calls_in_flight` fail.** It now waits up to 30 s
   for the lock; only a probe, which holds it for an instant, can be in the way.
8. **Ollama memory did not follow `OLLAMA_NUM_PARALLEL`.** Above 4 parallel calls the renderer
   needs `--ollama-memory-gi`, which sets the sidecar limit (request half).
9. **A finished call could wait about 6 hours.** `with_retry(..., worker=False)` no longer
   retries a busy worker lock for `finish_triage`, which already waited `FINISH_LOCK_WAIT`.
10. **`prepared_input.source_root` was dead state.** It is no longer recorded.

### Third review verification

- `uv run pytest`: 1534 passed; `ruff check .` clean; all changed files formatted.
- New or changed tests: a changed CPG, a changed shared source, and a referenced copy without
  metadata each build privately from the snapshot, record the rejection, and leave the shared
  copy as it was; a failed shared build keeps `prepare.log` and its diagnostics; a new
  frontend jar and a changed JDK `release` change the key; `auto` selection passes
  `share_cpg` and `heap_mb`; `calls_in_flight` waits out a 0.4 s probe and fails without a
  wait; a busy worker is tried once with `worker=False`; with three 0.3 s calls deferred,
  local time stays under 0.25 s above provider time (0.87 s above it with the fix removed);
  the renderer refuses Ollama above 4 without memory, sets 64/32 GiB, and refuses 7, 1025 and
  a string. The timing-sensitive tests passed three repeated runs.

### Third review non-claims

- A rejected shared copy stays on disk and each later profile builds privately until an
  operator removes it; there is no rebuild command.
- The Ollama memory need per parallel slot is not computed; above 4 the operator states it.

## Phase 4 — what was added

The obstacle was the worker lock: `joern.discover` held it for the whole scan, and triage needs
it for every bundle, reservation and result. Phase 4 changes when the scan holds it, not who
decides.

- `persistence.exclusive_worker` now yields a `WorkerLock` whose `paused()` releases the lock
  and takes it back (waiting up to an hour) before the caller writes again. Lock polling backs
  off from 10 ms to 250 ms; with fixed 0.5 s steps, each short turn between the threads cost up
  to 0.5 s.
- `persistence.patient_workers(seconds)` makes every `exclusive_worker` in the process wait up
  to that long instead of failing at once. Inside it, `csv_pipeline.transient` no longer
  retries a busy worker lock, so no wait is multiplied.
- `joern.discover(pause_worker=True)` pauses the lock only around the `prepare` and `analyze`
  subprocesses. Setup (attempt row, source copy, shared-copy check) and `normalize_and_verify`
  stay under the lock, and the latter already checks the source, query and CPG again.
- `joern_cpg.building` holds `<state>/locks/cpg-<key>.lock` while an attempt builds or checks
  a shared copy. While the lock is paused, a second worker with the same key gets the Phase 2
  private-build fallback (`Shared CPG is being built by another worker`) instead of clearing a
  build that is still running. The lock file is outside `scans/`, so `storage-audit` does not
  list it.
- `csv_pipeline` is split into steps that the sequential path calls in the same order as
  before: `scan_one` (with `on_done` and `stop` on `scan_profiles`), `discover_language`, and
  `TriageStage` (the triage stage, its sweep and `inflight.lock`, one entry at a time).
- `scan_and_triage` runs `scan_profiles` on a daemon thread. Each finished entry goes through a
  queue to the main thread, which runs discovery when the entry is its language's anchor
  (`discovery_anchor` over the entries received so far: the first usable one, as before) and
  then triages it. Languages without an anchor get their discovery pass at the end, in detected
  order. A scan thread error is raised after the received entries are triaged; a main-thread
  error sets `stop`, waits for the running scan (not after an interrupt) and is raised.
- `--overlap-scan-triage` (default off) on `run-pipeline-from-csv` and on the renderer.

Measured with fakes (three Java profiles, `analyze` 1.0 s each, three candidates per profile,
0.3 s per provider call, concurrency 1): 6.01 s sequential, 4.15 s overlapped (best possible
about 3.9 s), with the same triage states. Before the polling change the overlapped run took
5.01 s.

### Phase 4 verification

- `uv run pytest`: 1545 passed; `ruff check .` clean; all changed files formatted.
- Overlapped and sequential runs over two Java profiles with LLM discovery give the same
  repository status, profile states and counts, triage states, findings, discovery passes and
  ledger order; discovery of the anchor comes before any triage in both modes.
- A profile is triaged while the next is still in `analyze` (the second `analyze` waits for
  the first provider call, which comes only from an overlapped run); a sequential run never
  does this.
- A scan thread error fails the repository after the first profile was triaged; a triage error
  starts no further scan and leaves no scan thread running.
- `patient_workers` waits for a held lock and restores itself; `paused()` lets another worker
  in and takes the lock back; patient mode does not retry a busy worker again; a paused scan
  frees the lock during `prepare` and `analyze` and an unpaused one does not; a copy that is
  being built elsewhere gives a private build, and the next scan reuses the copy again.
- The deferral timing test was made robust: with 0.8 s calls it allows 0.5 s of local work (it
  had failed once by 0.003 s under disk load); with the fix removed it is 1.78 s over.
- The workspace fake now emits the rule of the query that runs, so several profiles of one
  language give usable attempts.
- The thread-sensitive tests passed three repeated runs.

### Phase 4 non-claims

- Not run with real Joern or a live provider; the gain on the pod is not measured. It is at
  most the smaller of scan time and triage time per repository.
- Step records of the scan thread and the main thread interleave in `steps.log` and in the
  summary's step table, and a repository failure names the last step recorded, which may be a
  triage step for a scan error.
- With more than one language, the provider calls come in another order than in a sequential
  run (see the Phase 4 review fixes); budget, request-cap and breaker outcomes can then differ.
- After an interrupt, the scan thread gets 60 s to record its killed stage; past that, its
  attempt stays `running`, as after a crash, and is scanned again on resume.
- Default off. It changes when the worker lock is held, so it should run on the pod once before
  it becomes the default.

### Phase 4 review fixes

An adversarial review of Phase 4 found five defects; all are fixed, with a test each. Each
test fails with its fix removed (checked by mutation).

1. **The sequential-order claim was too wide.** A sequential run does discovery for every
   language before any triage; an overlapped run does discovery for a later language after the
   earlier languages are triaged. With a budget, a request cap or a breaker stop, other calls can
   then get the remaining capacity, and the ledger order changes. The order is kept as it is
   (keeping the sequential order would remove most of the overlap with more than one
   language); the guide now states the difference, and
   `test_overlap_discovers_a_later_language_after_earlier_triage` records both orders.
2. **The pause let other processes in.** `paused()` released `worker.lock` for every process,
   so a `scan` or `triage` command could start a second JVM, or keep the lock long enough that
   the take-back or `finish_triage` failed after an hour. While paused, the scan now holds
   `worker-pause.lock` with its PID; `exclusive_worker` in another process lets the lock go again
   and stays busy (`WORKER_BUSY`, or it waits in patient mode). The OS frees the marker if the
   process dies. If the take-back still fails, `WorkerLock.held` stays false, `exclusive_worker`
   does not unlock, and `joern.discover` writes nothing: the attempt stays `running`, as after a
   crash. Before, it wrote a failed report without the lock and named `analyze` as the stage.
   Tests: a separate process gets `WORKER_BUSY` during the pause and enters after it; a failed
   take-back leaves `held` false and the other holder's lock in place; a scan that cannot take
   the lock back leaves its attempt `running`.
3. **A scan failure named discovery wrongly.** A language that the scan did not finish got
   `no_usable_attempt`. It is now `scan_failed`; a language whose profiles were all scanned
   keeps the usual result.
4. **Discovery stopped the overlap.** Live discovery held the worker lock across its provider
   call (up to 600 s, plus HTTP 429 waits), so a paused scan could not take the lock back. The
   call now runs outside the lock, after its `running` row and reservation are recorded; the
   answer, its candidates and the final state are recorded under the lock, which waits up to
   one hour because the answer may be charged. No sweep marks a running discovery row
   `unknown`, so no `inflight.lock` is needed. A standalone `llm-discover` command now also
   lets other commands in during its call, as triage does.
5. **An interrupt left Joern running.** `stage()` starts Joern in its own session and killed it
   only on a timeout. It now kills the process group on any exception, records the running
   groups, and `stop_running()` kills them and starts no new stage until `allow_running()`. On
   an interrupt, `scan_and_triage` calls it and waits up to 60 s for the scan thread. This was
   older than Phase 4, but the overlap made it more likely.

Verification: `uv run pytest`: 1554 passed; `ruff check .` clean; all files formatted.

## Rules that do not change

- No candidate is dismissed, merged across profiles or skipped to save time.
- Failed gates still abstain; zero candidates is still not a clean result.
- Report content stays independent of the order in which concurrent calls finish.

## Non-claims

- The time estimates above are not measured. Phase 0 exists to measure them.
- Nothing in this slice makes discovery or triage more complete or more correct.
