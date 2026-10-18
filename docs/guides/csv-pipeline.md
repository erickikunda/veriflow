# CSV pipeline — `run-pipeline-from-csv` (Slice 160)

One command takes a repository CSV through intake, Joern discovery for every bounded profile of
every detected language, advisory triage of every candidate, report export and a summary. It
processes rows strictly one at a time. Its output is **candidates and advisory outcomes**: no
entry is a confirmed vulnerability, `verified_finding_count` stays `null`, and zero candidates
is not a clean result.

## Run on a host

```sh
uv run veriflow --state-dir .veriflow run-pipeline-from-csv repos.csv \
  --input-root /data/archives \
  --advisory-config advisory.json \
  --joern-home /opt/joern-cli \
  --output-dir work/pipeline/nightly
```

The CSV uses the intake columns (`repo_id, source_type, source_uri, owner, classification`, plus
optional `sha256`, `scan_profile`, `acquisition_receipt`, `acquisition_sha256`). Archives must be
under `--input-root`. Git and GCS sources must be acquired first by the networked acquisition
container; this command does not acquire.

| Option | Default | Effect |
|---|---|---|
| `--output-dir` | `work/pipeline/<UTC timestamp>` | Logs and reports; may already exist |
| `--unmetered / --no-unmetered` | on | Bypass budget checks; charges are still recorded |
| `--allow-degraded-evidence / --no-…` | on | Send incomplete and ungated bundles; results stay unverified |
| `--budget-micro-usd`, `--max-requests` | none | Required with, and only accepted with, `--no-unmetered` |
| `--rescan-empty` | off | Scan again profiles whose last attempt found zero candidates |
| `--reimport` | off | Import again rows whose archive changed or whose import failed |
| `--force-reimport` | off | Import every row again (new runs, full rescan and triage) |
| `--retry-unknown` | off | Send again calls stored as `unknown`; the provider may charge twice |
| `--triage-concurrency N` | 1 | Provider triage calls in flight at one time (1–32) |
| `--share-cpg / --no-share-cpg` | on | Build one CPG per snapshot and language for all its profiles |
| `--joern-heap-mb N` | 2048 | Heap of each Joern JVM (1024–262144); one JVM runs at a time |
| `--overlap-scan-triage` | off | Triage each profile while Joern scans the next one |
| `--ungated-triage / --no-ungated-triage` | on | Send candidates of profiles without a reviewed gate |
| `--llm-discovery` | off | Add one LLM discovery pass per detected language |
| `--llm-discovery-config` | `--advisory-config` | Separate model config for discovery |
| `--llm-discovery-max-output-tokens` | config value | With `--unmetered`: discovery output tokens above the config ceiling (128–128000) |
| `--llm-discovery-timeout-seconds` | config value | With `--unmetered`: discovery request timeout above the config's 120 s (1–600) |
| `--joern-repair-dir`, `--rust-home` | none | Needed for C# and Rust; missing ones become scope errors |
| `--no-check-connectivity` | check on | Skip the TCP probe of live endpoints |
| `--replay`, `--llm-discovery-replay` | none | Replay responses for replay configs |

The engine is always Joern and the language is always `auto`. State must be initialized or
upgradeable; the command runs the Alembic upgrade itself.

## Profiles

Discovery runs every packaged profile of each detected language, then the active runtime
profiles: the trusted directory (`<state-dir>/profiles`) in the default mode, and approved
registry profiles in both modes. Start with `--profile-mode approved` (or
`VERIFLOW_PROFILE_MODE=approved`) to run only approved runtime profiles. The `initialize` step
logs the mode, registry version and every skipped profile; see
[runtime Joern profiles](runtime-joern-profiles.md).

## What happens per row

1. **preflight** — values are stripped as intake strips them. A repeated `repo_id` fails that
   row (`row-<n>` folder) and leaves the first row's output alone. The row classification must
   be in `allowed_classifications` of every config in use.
2. **import** — the latest snapshotted run for `repo_id` is reused when its `source_uri` and
   archive SHA-256 still match. A changed archive stops that row until you pass `--reimport`,
   which imports only changed or failed rows. Otherwise the row is submitted as a one-row
   `intake.csv` with a key derived from its bytes, so an interrupted import resumes instead of
   duplicating.
3. **select** — `joern_selection.selection(manifest, "auto")` lists the detected languages and
   every (language, profile) pair.
4. **scan** — per pair: reuse the latest usable attempt (`partial` or `completed`); scan again
   when there is none, when it failed, or when it is empty and `--rescan-empty` is set. With
   `--share-cpg` (the default, Slice 165), the profiles of one language use one prepared
   source copy and one CPG under `<state-dir>/scans/cpg/<key>/`. The key covers the Joern
   version, a fingerprint of the installed tools (name, size and modification time of the
   Joern launchers and of every file under `lib/` and `frontends/`, the Rust toolchain's `bin`,
   and the JDK path and `release` file), language, frontend, C# repair identity, snapshot,
   prepared files and Cargo manifest; it does not cover the query, the profile or the heap. A
   changed tool installation therefore builds again. The first profile builds and publishes
   the CPG (`cpg.json` is written last); each later profile checks the CPG digest and every
   prepared file before anything reads them, and the CPG digest again after `analyze`. A
   shared copy that fails its check, or that lost its `cpg.json` while attempts still refer to
   it, is never used, changed or deleted: that attempt builds its own private CPG from the
   verified snapshot and records `prepared_input.shared_cpg_rejected` (key and reason). Later
   profiles do the same until an operator removes or rebuilds the copy. A CPG changed during
   `analyze` fails the attempt at `normalize_and_verify`. A build that failed or was
   interrupted is not published and is built again by the next profile; its `prepare.log` is
   still copied into the attempt. `storage-audit` lists each shared copy in
   the `scans/cpg` area as `referenced` or `unreferenced`; a referenced copy is needed by the
   evidence gate of the attempts that name it. Each attempt records `prepared_input.shared_cpg` (key, `reused`,
   `cpg_sha256`, `built_by_attempt`) and keeps a copy of `prepare.log`.
5. **llm-discovery** (only with `--llm-discovery`) — one pass per detected language, attached to
   that language's first usable attempt. The request key includes the attempt and config digest.
6. **triage** — every candidate of every usable attempt. Bundles, reservations and results
   are made one at a time in fingerprint order; with `--triage-concurrency N`, up to N
   provider calls wait at the same time (Slice 165). Joern candidates use
   the reviewed policy of their profile where one exists (`joern_claims.policy_for`).
   LLM-discovered candidates always use the exploratory gate, never a Joern profile gate. A
   failed candidate is logged and skipped. `budget_exhausted` or `request_limit_exhausted`
   stops triage for the row. In a metered run, a budget that is full only of reservations in
   flight does not stop it: the pipeline waits for those calls, then decides again. Three
   fresh calls in a row that end `unknown` stop provider traffic for the rest of the run
   (`provider_unavailable`). An HTTP 429, in triage or in LLM discovery, is sent again after
   5, 10, 20 and 40 seconds (each retry is logged as `rate_limited_retry`); if the provider
   still refuses, the call is stored as `rate_limited` with no charge. A 429 does not count
   toward the `unknown` limit, but three such calls in a row stop provider traffic for the run
   (`provider_rate_limited`), for example when an account quota is used up. Once stopped, the
   run stays stopped; calls already in flight still finish and are recorded, also after an
   error or an interrupt. The run result and summary record `provider_stop_reason`
   (`provider_unavailable` or `provider_rate_limited`); the older `provider_unavailable` field
   is true only for the first.
   The step `triage sweep` marks calls left `running` by an earlier process `unknown`, once,
   before the first profile; if it fails, it is logged and triage goes on. While the pipeline
   has calls in flight it holds `inflight.lock`, and a `triage` command started meanwhile does
   not mark them `unknown`. A finished call waits up to one hour for the worker lock, because
   its answer may already be charged.
   With `--overlap-scan-triage` (Slice 165), a worker thread scans the profiles in plan order
   while the main thread runs LLM discovery for each language's anchor as soon as it is
   scanned, and then triages each profile. Discovery anchors and the triage order are those of
   a sequential run. With one language, the provider calls also come in the same order. With
   more than one, they do not: a sequential run does discovery for every language before any
   triage, but an overlapped run does discovery for a later language after the earlier
   languages are triaged. Thus a budget, a request cap or a breaker stop can then fall on
   other calls, and the ledger order changes. The scan releases the worker lock while Joern
   `prepare` and `analyze` run, and checks the source, query and CPG again before it stores
   anything; every other step in the pipeline process waits for the lock instead of failing
   (up to one hour). Another process (for example a `scan` or `triage` command) still finds
   the lock busy during the pause, as it does in a sequential run, so only one Joern JVM runs
   at a time in the state directory. A scan that cannot take the lock back writes nothing; its
   attempt stays `running`, as after a crash. A scan thread error fails the repository after
   the profiles already scanned are triaged; LLM discovery of a language that the scan did not
   finish is recorded as `scan_failed`. A triage error starts no further scan and waits for the
   one that runs. An interrupt kills the running Joern stage and waits up to 60 s for the scan
   thread to record it as failed.
7. **export** — publish each attempt again (so triage history is included) and write its files.
8. **summary** — the repository summary, written even when an earlier step failed.

A failure in one row never stops the next row. The command exits 1 when any row failed.

## Resume

Run the same command again. Imports, usable scans and triage calls are reused. A triage request
key is derived from the advisory config digest, adapter identity, attempt, candidate, bundle,
review policy, `--unmetered` and `--allow-degraded-evidence`. So:

- A stored call is returned with no provider call.
- A call that ran out of budget, or stopped at `unsupported_rule` / `incomplete_evidence`, is
  sent again when you rerun with the flag that removes that stop.
- A new envelope, bundle builder or model config makes a new bundle or key and triages again.
- Calls stored as `unknown` (a provider error or an interrupted call) are retried only with
  `--retry-unknown`, because the provider may already have charged for them.
- Calls stored as `rate_limited` (triage or discovery) are sent again with no flag: the
  provider did not process them. They do not count toward `--max-requests` or the ledger's
  `request_count`.

A repository with any candidate that has no model answer is `partial`, and its summary names
the states.

## Ungated profiles and model verdicts

Only 9 of 24 packaged profiles have a reviewed evidence gate. For a Joern candidate without one,
`assess_evidence` returns `unsupported_engine`, so the advisory outcome is always `abstain`,
whatever the model says. The summary therefore shows the raw model verdict in a separate,
unverified column (`Model verdict (unverified)`, `by_model_verdict`). Use
`--no-ungated-triage` to skip those candidates and save the cost; they then stay `not_triaged`.

## SQLite state

- The pipeline holds `pipeline.lock` for the whole run. Each stage still takes the
  `exclusive_worker` file lock and short SQLite transactions; no transaction is open while
  Joern or a provider runs.
- When another process holds `exclusive_worker`, or SQLite reports `database is locked` /
  `busy`, the stage waits and retries up to six times (1, 2, 4, 8, 16 s). Every wrapped stage is
  idempotent or resumable. Avoid other write commands on the same state directory during a run;
  read commands are safe under WAL.
- Some other commands (reviews, rule registry, import controls) nest transactions, so the
  store keeps deferred `BEGIN`; a global `BEGIN IMMEDIATE` would deadlock them.

## Output

```text
<output-dir>/
  pipeline.log                 JSON lines for every step of every row
  summary.{json,md,html}       run summary: one row per repository, totals, legend
  <repo_id>/
    steps.log                  JSON lines for this repository
    intake.csv                 the one-row CSV submitted (only when imported)
    summary.{json,md,html}     repository summary
    triage-ledger.json         full run triage ledger, all pages (includes model results)
    discovery-report.json      only with --llm-discovery
    <language>-<profile>/
      report.{json,md,html}, scan.csv, candidates.csv, results.sarif,
      scan-report.md (scan-report-NNN.md per 1000 candidates when larger)
```

Logs never contain source text. `results.sarif` and `triage-ledger.json` can contain sensitive
detail; treat the output directory like the source archives. The progress lines also go to
stderr; the final JSON goes to stdout.

The repository summary follows the OpenAnt overview, adapted to this tool: overview (run,
snapshot, languages, provider, metering, cost from the run ledger), candidates grouped by
advisory outcome (`needs_review`, `likely_false_positive`, `abstain`, `not_triaged`), the
discovery-profile table, the step table with durations, problems, coverage gaps and the
category legend. There are no disclosure documents.

## Where the time went

Every summary has a `time_by_stage` table (Slice 165): elapsed seconds and step count per stage
(`scan`, `triage`, `export`, …), slowest first. Each triaged profile also records
`triage.timing`: `bundle_seconds` (evidence bundles), `triage_call_seconds` (local triage work
plus provider time) and `provider_seconds` (provider calls, 429 retries included). Likewise
`provider_calls` counts HTTP requests, so each 429 retry counts; the ledger's `request_count`
counts stored requests without `rate_limited` rows, so the two can differ. Both are
summed per candidate; with `--triage-concurrency` above 1 they can be larger than the stage's
wall time. Logs written before the concurrent version measured `triage_call_seconds` as the
wall time of each call, so do not compare the two directly. With `--overlap-scan-triage`,
`scan` and `triage` steps run at the same time, so the stage totals can add up to more than the
repository's `duration_seconds`; compare that wall time instead. Each Joern attempt
records `stage_seconds` for `source_copy`, `query_load`, `prepare` (the CPG build), `analyze`
and `normalize_and_verify`; a failed stage keeps its time until the failure.

To read a log from a run that started before this change, or one that a pod did not finish,
copy it out and total it on the host. The command reads only the file:

```sh
oc cp <pod>:<output-dir>/pipeline.log work/pod-pipeline.log
uv run veriflow pipeline-timing work/pod-pipeline.log
```

A line that is not JSON, or a finished step with wrong types, is counted in `malformed_lines`,
not raised. The output keeps run-level steps (such as `initialize`) in `run_steps`, apart from
`repositories`; `total` includes them and each repository's `summary` step. The summaries
leave both out, so their totals are a little smaller. Elapsed time says nothing about coverage
or results.

## Providers

- **Anthropic / OpenAI**: the config needs `allow_source_transmission: true`, explicit pricing,
  an allowed HTTPS endpoint and `api_key_env` set in the environment.
- **Ollama**: the config endpoint must be a numeric loopback `http://127.0.0.1:<port>/api/chat`
  with a locally installed model.

## Run on OpenShift

Build the image (C# and Rust need their own base):

```sh
uv build
docker build -f containers/Containerfile.pipeline -t veriflow:pipeline-linux-poc .
docker build -f containers/Containerfile.pipeline \
  --build-arg BASE=veriflow:joern-csharp-advisory-linux-poc@sha256:<digest> \
  -t veriflow:pipeline-csharp-linux-poc .
```

Mirror it and render a Job (the renderer never contacts a cluster):

```sh
uv run python scripts/render_ocp_pipeline.py --namespace scan --name nightly-20261012 \
  --image registry.example/veriflow-pipeline@sha256:<digest> \
  --input-pvc archives --reports-pvc reports --state-pvc veriflow-state \
  --config-secret advisory-config --provider anthropic \
  --api-key-secret anthropic-key --api-key-env TRACEPROOF_ANTHROPIC_API_KEY \
  --egress-cidr <provider CIDR> --output work/nightly.json
oc apply -f work/nightly.json
```

- `/input` holds the CSV (`--manifest`, default `repos.csv`) and the archives, read-only.
- `/config/advisory.json` comes from the config Secret; the API key Secret uses the key `api-key`.
- Reports go to `/reports/<job name>`.
- `/state` holds SQLite and scan artifacts and **must persist** for resume. Use a block-backed
  PVC with `ReadWriteOncePod` (or RWO, and never two Jobs on one PVC at a time); never RWX or
  NFS storage.
- `/work` and `/tmp` are emptyDir scratch; the Joern base image uses `/work` as HOME.
- Hosted providers: the NetworkPolicy allows DNS and TCP 443 to the given CIDRs only.
  NetworkPolicy cannot filter by host name; use an EgressFirewall for that.
- Ollama: `--provider ollama --ollama-image <digest> --ollama-models-pvc <pvc>` adds a native
  sidecar (`initContainers` with `restartPolicy: Always`, OpenShift 4.16 or later) on
  `127.0.0.1:11434`, and no egress. Its startup probe runs `ollama list` inside the pod,
  because kubelet TCP probes come from the node and cannot reach the pod loopback. Models must already be on the models PVC, and the image must
  run as an arbitrary non-root UID.
- `--toolchain csharp|rust` adds the repair directory or Rust home of the matching image.
- `--rescan-empty`, `--reimport`, `--force-reimport`, `--retry-unknown` and
  `--llm-discovery` pass through. `--joern-heap-mb N` passes through when it is not 2048, and
  raises the pipeline container's memory limit to the larger of 8 GiB and 1.5 × the heap +
  2 GiB (the request is 2 GiB less). `--no-share-cpg` and `--overlap-scan-triage` pass through. `--triage-concurrency N`
  (1–32) passes through when it is
  above 1. Check the provider's rate limits and the egress proxy before you raise it. With
  `--provider ollama`, the sidecar gets `OLLAMA_NUM_PARALLEL` equal to that value, so Ollama
  answers the calls together instead of queuing them into timeouts. Each parallel slot holds
  its own context cache, so above 4 the renderer requires `--ollama-memory-gi N` (8–1024),
  which sets the sidecar limit to N GiB and its request to half; the default stays 24 GiB. On a host, set `OLLAMA_NUM_PARALLEL` yourself.

The image and Job are rendered and unit-tested only. They are not OCP-qualified.
