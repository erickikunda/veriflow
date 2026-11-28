# PR scan pipeline: implementation plan

Status: proposed. The distributed fleet work stops after F03 (commit `22fac24`) until this
plan is complete. After that, F04 continues as the fleet plan states.

## 1. Outcome and scope

A developer sends a GitHub pull request URL to a VeriFlow REST API. VeriFlow scans the code
that the pull request changes for an effective CWE list. It returns the full triage output as
JSON. The scan runs three stages: deterministic Joern discovery, LLM-assisted discovery and
LLM-assisted triage.

The operator configures two things before the API starts:

- One or more GitHub hosts: github.com, GitHub Enterprise Server, or GitHub Enterprise Cloud
  with data residency (`*.ghe.com`). Each host has its own personal access token (PAT) with read
  access to the repositories. A github.com PAT does not authenticate on an Enterprise host.
  When PR comments are enabled for a host, its PAT also needs write access to pull request
  comments (section 9.3).
- The default CWE list for PR scans.

The request contains:

- `pr_url` (required).
- `cwes` (optional): a list of CWE identifiers.
- `cwe_mode` (optional): `add` (default) adds `cwes` to the default list; `replace` uses only
  `cwes`.
- `comment` (optional, default `false`): post or update one comment on the pull request when
  the run is final. The GitHub Action sets it to `true`.

Developers can start a scan from a GitHub Action, on pull request events or on demand
(section 9). The comment gives each candidate's CWE and location, the model assessment
(`needs_review`, `likely_false_positive` or `abstain`), the model's explanation and the
model-reported confidence. All three are unverified model output.

The result is a set of **candidates** with triage records. It is never a verdict. A PR scan
with zero candidates does not mean that the pull request is safe. The result must show each
coverage gap: unsupported CWEs, skipped languages, files outside the scan scope, abstained
triage and a stopped budget.

### Non-functional requirements

- **Low API latency.** `POST` returns in less than 300 ms because it does not wait for the scan.
  A caller can ask the API to wait for a bounded time (`wait_seconds`). The plan measures the
  end-to-end time for each stage. It does not promise a scan time before P08 measures it.
- **Low LLM cost.** Each stage that can skip a model call does so with a deterministic rule.
  Each skip is recorded with its reason. The target is zero model tokens when the change has no
  relevant code, and zero tokens when the same evidence was triaged before.
- **Same evidence discipline as the local pipeline.** Claim gates run before and after each
  model call. A failed claim abstains. It never dismisses a candidate.

### Non-goals

- No commit statuses, Checks API runs or line annotations. The Action's job result is the only
  pass/fail signal. A later slice can add a check run.
- No write access to GitHub except pull request comments. The PAT never pushes, approves,
  merges, labels or closes.
- No calibrated confidence. The model reports its own confidence; VeriFlow does not measure it
  and no gate uses it.
- No execution of repository code, build or dependency install.
- No multi-host scheduling. That is the fleet's job. Section 10 describes how the fleet can
  absorb this pipeline later.

## 2. Request flow

```
POST /v1/pr-scans
  │  validate URL, CWEs, token, idempotency key            (synchronous, < 300 ms)
  │  resolve effective CWE list and support matrix
  │  request-level dedup: same head SHA + CWE set + config → existing run
  ▼
queue row (SQLite)  ──►  worker
  1. resolve PR      GitHub API: base/head SHA, changed files, hunks
  2. acquire         tarball of head SHA → existing intake → content-addressed snapshot
  3. plan            changed languages × profiles whose cwe_scope ∩ effective CWEs ≠ ∅
  4. scope           diff closure: changed files + bounded import/call neighbours
  5. discover        Joern: one CPG per (scope, language), profiles in one JVM
  6. label           each candidate: in_diff / touches_diff / outside_diff
  7. llm-discover    one diff-hunk packet per language, only for LLM-eligible CWEs
  8. dedup           merge candidates with the same location key across origins
  9. triage          verdict cache → gate → model call only on a cache miss
 10. publish         immutable report + PR result envelope
 11. comment         if requested: create or update the one VeriFlow comment on the PR
  ▼
GET /v1/pr-scans/{run_id}/result
```

## 3. Reuse of existing machinery

| Need | Reuse | Change |
|---|---|---|
| Archive bounds, manifest, snapshot identity | `artifacts.py`, `intake.py` | Receipt kind `github_pr` on a `pvc` intake row; the tarball comes from the GitHub API |
| Credential in the Git/HTTP environment, never in argv | `git_credentials.py`, `git_transport.py` | New PAT credential mode for a host allowlist, not one exact URL |
| Shared CPG per snapshot and language | `joern_cpg.py` (`cpg_key`, `open_shared`, `publish`) | Key the CPG on the scope content digest, not only the snapshot (P08) |
| Profile catalog and CWE scope | `joern_profiles.py`, `profiles/joern-packaged.json` | Fill the `cwe_scope` values that are `null` today (P00) |
| Scan or reuse one profile | `csv_pipeline.scan_one`, `joern_pipeline.scan_run` | Called from the PR orchestrator |
| LLM discovery | `llm_discovery.py` (packet, proposals, replay) | New selection policy `pr-diff-hunks-v1` and `target_cwes` (P06) |
| Bundles, claim gates, abstention | `bundles.py`, `claims.py`, `joern_claims.py` | None |
| Triage reservations, budget, idempotent keys | `triage.py`, `csv_pipeline.triage_candidates` | Verdict cache in front of `prepare_triage` (P07) |
| Concurrent provider calls | `triage_concurrency` in `PipelineOptions` | Default above 1 for the API |
| Immutable reports and formats | `reports.py`, `sarif_export.py` | PR result envelope on top |
| Stage timings | `pipeline_timing.py`, `stage_seconds` | Report them for each PR run |
| HTTP stack | `fastapi`, `uvicorn` in the `fleet` extra | New `api` extra, or reuse `fleet` |

### Fingerprints, hashes and dedup

The current candidate `fingerprint` (`sarif.fingerprint`) includes `snapshot_id`. Each push
makes a new snapshot, so this fingerprint cannot match across pushes. The plan adds one new
derived value and keeps the old one unchanged:

- **Location key.** `sha256(cwe, sink path, normalized sink line text, source path, normalized
  source line text)`. It has no line numbers and no snapshot. Use it for:
  - dedup of the same flow from two profiles, or from a profile and LLM discovery;
  - the match of a candidate to the same candidate in an earlier push of the same PR;
  - the `pre_existing` label when a base scan exists (P09).
- **Evidence digest.** `sha256` of the canonical triage request body after removal of
  volatile identifiers (`run_id`, `attempt_id`, `snapshot_id`, candidate and bundle IDs), plus
  the model config digest, `PROMPT_VERSION`, `GATE_VERSION` and the review policy. Use it as the
  verdict cache key. Line numbers stay in the digest, so a moved excerpt is a cache miss. A miss
  is safe; it costs one call.
- **Scope digest.** `sha256` of the sorted `(path, sha256)` pairs of the files in the scan
  scope, plus the tool fingerprint. Use it as the CPG cache key and the Joern result cache key.
  Two pushes that change the same files the same way reuse one CPG.
- **Request key.** `sha256(host, repo, head SHA, base SHA, sorted effective CWEs, scope mode, config
  digest)`. A second request with the same key returns the existing run with no new work.

A verdict cache hit still runs the claim gate against the current bundle. The cached decision
must pass the gate again, or the candidate abstains. The result marks each reused decision with
`triage_source: "cache"` and the original call ID.

## 4. Effective CWE resolution and support

Add a packaged PR-scan CWE catalog, `src/veriflow/profiles/pr-scan-cwes.json`. One entry for
each CWE:

- `id` (`CWE-89`), `name`.
- `llm_discovery`: `true` when the LLM discovery prompt and the exploratory gate accept this
  CWE. P00 starts with CWE-22, 78, 79, 89, 94, 502, 601, 611 and 918.
- `markers` (added in P06): per-language strings for the diff prefilter.

The deterministic routes are not in this file. `pr_scan_cwes.routes` reads them from the
`cwe_scope` of the effective profile catalog, so runtime profiles with a CWE also count. A test
checks that every packaged deterministic CWE has a catalog entry.

Normalize input: `89`, `cwe-89` and `CWE-089` all become `CWE-89`. Reject a malformed value with
a field error. Do not reject an unknown CWE; report it.

For each effective CWE and each language in the pull request, the result gives one status:

| Status | Meaning |
|---|---|
| `deterministic_and_llm` | A Joern profile exists for this language, and LLM discovery accepts the CWE |
| `deterministic_only` | A Joern profile exists; LLM discovery does not accept the CWE |
| `llm_only` | No Joern profile for this language; LLM discovery accepts the CWE |
| `unsupported` | No stage scans this CWE for this language |
| `no_changed_source` | The pull request changes no source file in this language |

`unsupported_cwes` lists each CWE that is `unsupported` for every changed language. The scan
continues for the other CWEs. When no effective CWE is supported, the run ends with the state
`no_supported_cwe`. It does not say `clean`.

Catalog defect fixed in P00: seven packaged profiles had `cwe_scope: null` but a clear CWE in
their rule (for example `python-flask-system-v1` is CWE-78, `express-request-eval-v1` is CWE-94,
the Java and C# `default` profiles are CWE-89). Only the explicit lookup-feasibility `default`
profiles keep `null`; their input is not a modeled request source.

## 5. Cost and latency levers

Each lever is a deterministic rule. Each skip is recorded in the result with its reason.

**Do less work.**

1. Request dedup by request key (section 3). A repeat request costs nothing.
2. Language filter: scan only the languages of changed source files.
3. CWE filter: run only profiles whose `cwe_scope` intersects the effective CWEs. Profiles
   with no CWE scope run only in `cwe_mode=add` with the defaults; P00 removes this case.
4. Diff closure scope (`scope_mode=diff-closure`, the default). The scope is the changed files,
   plus the files they import, plus the files that call changed functions, to a bounded depth
   and file count. The tree-sitter index in `indexing.py` gives these edges. The result records
   the scope size and the edges that the bound cut. `scope_mode=full` scans the whole snapshot.
   The diff closure can miss a flow that passes through a file outside the scope. The result
   states this limitation every time.
5. Relevance label for each candidate: `in_diff` (a flow location is on a changed line),
   `touches_diff` (a flow location is in a changed file), `outside_diff`. By default, only
   `in_diff` and `touches_diff` go to triage. `outside_diff` candidates stay in the result with
   `triage: not_requested`.

**Make fewer and smaller model calls.**

6. Diff-hunk LLM discovery packet. The packet contains changed hunks with bounded context, in
   place of whole-repository marker files. It asks only for LLM-eligible effective CWEs.
7. Zero-call discovery skip. When no hunk contains a marker for an LLM-eligible effective CWE,
   do not call the model. Record `llm_discovery: skipped_no_marker`. This is a coverage gap, not
   a negative result. An operator flag can turn the skip off.
8. Dedup before triage (location key). Triage one candidate for each location key. Copy the
   result to the others with a reference.
9. Verdict cache (evidence digest). A new push that leaves a flow unchanged reuses the decision.
10. Prompt prefix caching. Put the static parts of the request first (instructions, schema,
    requirements) and the bundle last. Anthropic needs an explicit `cache_control` mark; OpenAI
    caches a long prefix automatically. This needs a `PROMPT_VERSION` change, so earlier replay
    hashes stay valid only for the earlier version.
11. Optional model tiers. The operator config can name one model for discovery and a different
    model for triage. The default uses one model.
12. Hard ceilings for each request: a budget in micro-USD, a request cap, and a daily operator
    cap. Reuse `set_budget`. A stopped budget gives `triage: stopped` and stays visible.

**Make each step faster.**

13. Snapshot cache: the content-addressed snapshot is reused when the head tarball is the same.
14. CPG cache by scope digest (P08). An unchanged scope reuses the CPG.
15. One JVM for each language. A combined script loads the CPG one time and runs every selected
    profile query. It writes one output section for each profile, so each profile keeps its own
    attempt and report. Today each profile starts its own `joern --script` JVM.
16. Overlap: discovery and triage start for a language as soon as its Joern step finishes. Reuse
    the `scan_and_triage` thread design from `csv_pipeline.py`.
17. Concurrent triage calls with `triage_concurrency` (default 4 for the API).
18. Warm Joern server pool (P09, only if P08 measurement shows JVM start is a large share).

## 6. REST API

Base path `/v1`. JSON only. Bearer authentication with a VeriFlow API token, or with a GitHub
Actions OIDC token (section 9.2). All IDs are opaque. Mutations accept
`Idempotency-Key`. Errors use `{"error": {"code", "message", "field"?}}` and never echo source.

| Route | Purpose |
|---|---|
| `POST /pr-scans` | Submit `pr_url`, `cwes?`, `cwe_mode?`, `scope_mode?`, `triage_scope?`, `comment?`, `trigger?` (audit only: source, event, actor, workflow run URL), `wait_seconds?` (0–60, default 0). Returns `202` with `run_id`, `status_url`, `effective_cwes`, `unsupported_cwes`; `200` with the result if the run finished within `wait_seconds` or the request key matched a finished run |
| `POST /pr-scans/preview` | Dry run with no scan and no model call: resolved SHAs, changed languages, effective CWEs and support matrix, planned profiles, scope size, cache hits, cost ceiling |
| `GET /pr-scans/{run_id}` | State, stage progress, timings, counters, `as_of` |
| `GET /pr-scans/{run_id}/result` | Full triage output JSON (section 7); `409` with the state while the run is not final |
| `GET /pr-scans/{run_id}/reports`, `GET /pr-scans/{run_id}/reports/{report_id}?format=json\|markdown\|html\|scan-csv\|candidates-csv\|sarif` | The immutable profile reports of the run through `reports.py`; non-JSON formats download as attachments with a sandbox CSP. A PR-level Markdown/HTML rendering comes with the comment renderer in P04 |
| `GET /pr-scans/{run_id}/candidates/{candidate_id}` | One candidate: evidence bundle, gate results, triage history |
| `GET /pr-scans/{run_id}/events?after=` | Ordered event feed with a cursor; optional server-sent events |
| `POST /pr-scans/{run_id}/cancel` | Stop the run; calls in flight finish and are recorded |
| `GET /pr-scans/{run_id}/summary` | The PR-level Markdown view (the comment body) as a download (P04) |
| `GET /pr-scans/{run_id}/comment` | Comment state (`not_requested`, `pending`, `posted`, `updated`, `skipped_newer_run`, `failed`) and the comment URL |
| `POST /pr-scans/{run_id}/comment` | Post or refresh the comment for a final run; idempotent; `409` while the run is not final |
| `POST /pr-scans/{run_id}/rescan` | New run for the same PR at its current head SHA, with the same inputs |
| `GET /pr-scans?repo=&pr=&head_sha=&state=&cursor=` | History, for example all runs of one PR |
| `GET /pr-scans/{run_id}/compare/{other_run_id}` | New, unchanged and gone candidates by location key, for example between two pushes |
| `GET /cwes` | CWE catalog with the support status for each language, and the default list |
| `GET /config` | Defaults and limits with no secret: default CWEs, modes, model identity, budget ceilings |
| `GET /usage?from=&to=` | Tokens, micro-USD, calls and cache hits for each day and token |
| `GET /health`, `GET /ready` | Process alive; ready means schema present, Joern home present, each host's PAT present and well formed, worker running. GitHub is not asked to accept the PAT, and comment write access cannot be proved before the first comment |

`wait_seconds` keeps the API response short by default. A CI job can poll `GET /pr-scans/{id}`
or read `/events`. A later slice can add an outbound webhook when a run is final.

## 7. Result JSON (shape)

```json
{
  "schema_version": "pr-scan-result-1",
  "run_id": "…",
  "state": "completed | completed_with_gaps | no_supported_cwe | failed | cancelled",
  "pull_request": {"url": "…", "repo": "owner/name", "number": 42,
                   "base_sha": "…", "head_sha": "…", "changed_files": 12},
  "cwes": {"default": [], "requested": [], "mode": "add", "effective": [],
           "unsupported": [], "support": [{"cwe": "CWE-89", "language": "java",
                                            "status": "deterministic_and_llm",
                                            "profiles": ["default"]}]},
  "scope": {"mode": "diff-closure", "files": 37, "bounded_out_edges": 4,
            "languages": [], "skipped_languages": []},
  "stages": [{"name": "joern java", "state": "completed", "seconds": 0.0,
              "reused": false, "reason": null}],
  "candidates": [{
    "candidate_id": "…", "location_key": "…", "origin": "joern | llm_discovery",
    "rule_id": "…", "cwe": "CWE-89", "relevance": "in_diff",
    "duplicates": [], "locations": [],
    "triage": {"state": "completed | abstained | evidence_rejected | not_requested | stopped",
               "source": "model | cache",
               "model_assessment_unverified": "needs_review | likely_false_positive | abstain",
               "model_confidence_unverified": "low | medium | high | not_reported",
               "explanation_unverified": "…", "counterevidence_unverified": "…",
               "gate": {}, "call_id": "…"}
  }],
  "llm": {"discovery_calls": 0, "triage_calls": 0, "cache_hits": 0,
          "input_tokens": 0, "output_tokens": 0, "charged_micro_usd": 0},
  "coverage_gaps": [],
  "limitations": [],
  "notice": "Candidates and unverified model output; not a security verdict."
}
```

## 8. Persistence, execution and security

**Persistence.** SQLite migration `0013` (P03) adds the first three tables; P04 adds
`pr_comments` and P07 adds `triage_cache`, each in its own migration:

- `pr_scan_requests`: run ID, token ID, idempotency key, body digest, in-flight dedup key,
  request key (set after the PR is resolved), repository, number, PR URL, the normalized
  request, state, head SHA, the internal VeriFlow run ID, attempts, cancel flag, `reused_from`,
  result digest, error, timestamps.
- `pr_scan_events`: ordered events for each run.
- `triage_cache`: evidence digest → triage call ID, model config digest, created time.
- `pr_comments`: `host/owner/repo#number`, GitHub comment ID, last run ID, last head SHA, SHA-256
  of the last body, state, attempts, timestamps. One row for each pull request.
- `api_tokens`: token ID, SHA-256 of the token, label, allowed `host/owner/repo` patterns,
  `may_comment` flag, rate limit, disabled flag. The plain token is shown one time at creation and never stored.

**Execution.** `veriflow serve` starts FastAPI and a bounded worker pool in one process. The
queue is the `pr_scan_requests` table. The default is one Joern job at a time and up to four
triage calls; the operator can raise both. At startup, rows left `running` go back to `queued`;
triage rows left in flight become `unknown`, as `mark_interrupted` does today. A requeued run
resumes in its own output directory, so its acquisition, import, scan attempts and recorded
model calls are reused and nothing is charged twice. The worker does not hold the
`exclusive_worker` lock for a whole scan; the import and scan steps take it as they do for the
CLI, so the CLI and the API take turns step by step. SQLite runs in WAL mode so that reads do not
wait for the worker.

As built in P03, `POST` makes no network call, so it can only dedup a run that is still queued
or running with the same inputs. The request key needs the head SHA, so the worker computes it
after it reads the PR metadata and before it downloads the archive; a finished run with the
same key is then reused (`reused_from`) with no archive download and no model call.

**Security.**

- The PAT comes from an environment variable or a file named in the operator config. It is
  never written to the database, a log, a result, an error or an LLM packet. Git and HTTP get it
  through the environment, as `git_credentials.credential_environment` does.
- Accept only `https://{host}/{owner}/{repo}/pull/{n}`, where `{host}` is a configured host.
  The operator config has one entry for each host:
  - `web_host`: for example `github.com` or `github.example.com`;
  - `api_base`: `https://api.github.com` for github.com, `https://{host}/api/v3` for Enterprise
    Server, `https://api.{subdomain}.ghe.com` for Enterprise Cloud with data residency;
  - `token_env` or `token_file`: the PAT for this host only;
  - optional `ca_bundle` and `proxy`, through `git_transport.transport_settings`.
- Send the PAT only to the `api_base` of its own host. Do not follow a redirect to a different
  host. An unknown host gives a field error before any network call.
- The repository identity is always `host/owner/repo`. The same `owner/repo` on two hosts is two
  repositories in the request key, the snapshot provenance, the token patterns and the history.
- **The PAT can read every repository. An API caller who can submit any URL can read source
  from every repository through the result excerpts.** Each API token therefore has an allowed
  repository pattern list. The default list is empty, so the operator must grant scope. This is
  the most important security decision in this plan.
- Bound the PR metadata: changed file count, patch bytes, tarball bytes (reuse
  `ArchiveLimits`). A pull request over a bound fails with a clear code, or scans with a
  recorded truncation, as the operator config selects.
- Joern runs with no network where `network_isolation.py` supports it. Only the acquisition
  step uses the network.
- Rate limit each token. Cap the queue depth.

## 9. GitHub Action and PR comments

### 9.1 Triggers

A repository adds one workflow file. It supports three triggers:

| Trigger | When | Inputs |
|---|---|---|
| `pull_request` (`opened`, `reopened`, `synchronize`, `ready_for_review`) | Automatic, on creation and on each push | CWEs from the workflow file |
| `workflow_dispatch` | On demand, from the Actions tab or `gh workflow run` | `pr_number`, `cwes`, `cwe_mode` |
| `issue_comment` with `/veriflow scan [CWE-89 CWE-79] [--replace]` | On demand, from the pull request | CWEs from the command |

The Action accepts an `issue_comment` command only from an author whose
`author_association` is `OWNER`, `MEMBER` or `COLLABORATOR`. The workflow can change this list.
A comment on an issue that is not a pull request does nothing.

A pull request from a fork gets no secrets on `pull_request`. The guide shows a
`pull_request_target` variant for forks. It is safe only because the Action never checks out
or runs pull request code. **Warning: do not add `actions/checkout` of the pull request head to
a `pull_request_target` job.** The guide puts this warning before the example.

When a new push arrives while a run of the same pull request and inputs is still queued, the
API returns that queued run (`deduplicated: true`); it reads the newest head when it starts, so
the older push costs nothing. A run that is already running may be scanning an older head, so a
new push gets a new run; the older one finishes, and the newer run's comment replaces its
comment. As built in P05, no separate `superseded` state is needed.

### 9.2 The Action

Location: `integrations/github-action/` in this repository, with `action.yml` (a composite
action) and `veriflow_action.py` (Python standard library only). A workflow uses it as
`uses: {owner}/{repo}/integrations/github-action@{tag}`, or from a copy in a separate repository.

Inputs: `api-url`, `api-token` (not needed with OIDC), `cwes`, `cwe-mode`, `comment` (default
`true`), `wait-minutes` (default 20), `fail-on` (`never` default, `needs-review`, `scan-error`).
Outputs: `run-id`, `state`, `candidates`, `needs-review`, `result-url`.

Steps of the Action:

1. Build the PR URL from `github.server_url`, the repository and the PR number. This works on
   github.com and on GitHub Enterprise Server.
2. Send `POST /v1/pr-scans` with `comment: true` and the `trigger` audit fields.
3. Poll `GET /v1/pr-scans/{run_id}` with backoff until the run is final or `wait-minutes` ends.
4. Write a short summary to `$GITHUB_STEP_SUMMARY`. Set the outputs.
5. Exit with the code that `fail-on` selects. `fail-on: needs-review` fails the job when at least
   one candidate has the model assessment `needs_review` and a passed gate. This is a review
   signal, not a verdict.

The Action does not write the comment. The VeriFlow server writes it with the host's PAT. So
there is one writer, and the comment appears even when the Action job times out or is
cancelled.

**Authentication.** Two modes:

- API token in a repository or organization secret, `VERIFLOW_API_TOKEN`. The token's
  repository patterns and `may_comment` flag apply.
- GitHub Actions OIDC (recommended). The job requests an ID token with audience `veriflow`.
  The server checks the signature against the issuer of the configured host
  (`https://token.actions.githubusercontent.com` for github.com, `https://{host}/_services/token`
  for Enterprise Server). The `repository` claim must equal the repository of `pr_url`. So a
  workflow can scan only its own repository, and no long-lived secret exists. The operator
  allows OIDC for each host and each repository pattern.

**Network.** The runner must reach the VeriFlow API. A GitHub-hosted runner needs an endpoint
on the internet with TLS. A self-hosted runner can use an internal endpoint. The guide covers
both.

### 9.3 The PR comment

**Permission.** For a fine-grained PAT: `Contents: read`, `Metadata: read`, `Pull requests:
read and write`. For a classic PAT: `repo` (private repositories) or `public_repo`. The classic
scope also gives push access, so the guide recommends the fine-grained PAT. The operator turns
comments on for each host (`comments_enabled`). A request with `comment: true` fails with `403`
when the host or the API token does not allow comments.

**One comment for each pull request.** The body starts with a hidden marker,
`<!-- veriflow:pr-scan:{host}/{owner}/{repo}#{number} -->`. The server finds the comment by the
marker and by the PAT user as author, and edits it. If none exists, it creates one. The
`pr_comments` row stores the comment ID, so a retry does not make a second comment. A run never
replaces the comment of a run created later for the same pull request (`skipped_newer_run`). A
comment failure does not change the scan result: the result file is immutable, so the comment
state is on the run status (`comment_state`, `comment_url`) and `GET /pr-scans/{id}/comment`,
and `POST /pr-scans/{id}/comment` can retry.

**Content.** Markdown, at most 60 000 characters (the GitHub limit is 65 536):

- The header: run state, short head SHA, effective CWEs, unsupported CWEs, scope mode, and the
  notice "Candidates and unverified model assessments; not a security verdict. Zero candidates
  does not mean that the change is safe."
- A table, one row for each triaged candidate, `needs_review` first: CWE, location as a link to
  `https://{host}/{owner}/{repo}/blob/{head_sha}/{path}#L{line}`, origin, relevance, model
  assessment, model-reported confidence, gate result.
- One `<details>` block for each candidate: the model explanation, the counterevidence and the
  cited lines.
- Coverage gaps, limitations, model calls, cache hits and cost.
- When the table is too long: the first rows and "N more candidates in the full result".

When the evidence gate rejects the model's citations, the row shows `abstained (evidence gate)`
and no model assessment. The model's text then stays out of the comment, because the gate did
not accept it.

**Model confidence.** Add `confidence: low | medium | high` to the triage `Decision` in
`models.py`, the same values as LLM discovery proposals. This changes `PROMPT_VERSION` (3 → 4).
A legacy replay without the field reads as `not_reported`. No gate and no filter uses the
confidence. The comment labels it "model-reported, not calibrated". A later evaluation slice
can measure it against labelled benchmarks.

**Untrusted text.** Model text can repeat instructions hidden in the source (prompt injection).
Before the comment is written:

- Escape HTML and Markdown control characters, and `|` inside tables.
- Change `@name` and `#123` into code spans, so that the comment does not notify people or link
  issues.
- Change each URL into a code span. Remove images.
- Bound each field (explanation 2 000 characters, counterevidence 1 000).
- Put no source text in the comment. Give the location as a link only.
- Take the target host, repository and number only from the request, never from model output.

### 9.4 Example workflow (draft for the guide)

```yaml
name: VeriFlow PR scan
on:
  pull_request:
    types: [opened, reopened, synchronize, ready_for_review]
  workflow_dispatch:
    inputs:
      pr_number: {description: "Pull request number", required: true}
      cwes: {description: "Extra CWEs, space-separated", required: false, default: ""}
      cwe_mode: {description: "add or replace", required: false, default: "add"}
  issue_comment:
    types: [created]
permissions:
  contents: read
  id-token: write        # OIDC mode only
concurrency:
  group: veriflow-${{ github.event.pull_request.number || github.event.issue.number || inputs.pr_number }}
  cancel-in-progress: true
jobs:
  scan:
    if: >-
      github.event_name != 'issue_comment' ||
      (github.event.issue.pull_request && startsWith(github.event.comment.body, '/veriflow scan'))
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - uses: {owner}/{repo}/integrations/github-action@v1
        with:
          api-url: ${{ vars.VERIFLOW_API_URL }}
          cwes: "CWE-89 CWE-79"
          fail-on: never
```

The workflow cancels an older job of the same pull request. The server run of that job goes on,
or becomes `superseded` (section 9.1).

## 10. Relation to the distributed fleet

This pipeline runs on one host. Its contracts must not block the fleet:

- The result schema, CWE catalog and request key are pure functions with no SQLite
  dependency. The fleet can reuse them in a `pr-scan-v1` policy template.
- The orchestrator calls stage functions with a store. The fleet worker in F05 can call the
  same functions.
- The PR routes are under `/v1`, not `/api/fleet/v1`. A later fleet slice can add a
  `pr-scans` route group that uses the same models.

## 11. Slices

Each slice gets `docs/development/pr-scan-pNN.md`, a `progress.md` entry and its own tests.
Unit tests never call GitHub, Joern or a model; they use fixtures, replay and monkeypatching.

### P00 — CWE catalog and effective CWE resolution

**Work.** Fill the `null` `cwe_scope` values in `joern-packaged.json`. Add
`pr-scan-cwes.json` and `pr_scan_cwes.py`: normalize, `add`/`replace`, support matrix for a set
of languages, `unsupported_cwes`. Add `veriflow cwes` (CLI) to print the catalog.

**Acceptance.** Normalization and field errors; `add` and `replace`; a CWE unknown to the
catalog; a CWE supported in one changed language only; no supported CWE. A test proves that the
`deterministic` part equals the profile catalog. The golden profile file is regenerated and
reviewed.

### P01 — GitHub PR resolution and acquisition

**Work.** `pr_scan_config.py`: hosts (github.com, Enterprise Server, Enterprise Cloud), the API
base and archive hosts for each, token references and limits. `github_pr.py`: URL validation
against the configured hosts, PR metadata (base and head SHA, changed files with status and
hunks), pagination with bounds, fork pull requests through the base repository. Fetch the head
tarball (one redirect to an allowed archive host, without the token), repack it, and write the
same output layout as `acquire-git`: `source.zip`, `acquisition.json` (receipt kind
`github_pr`), `input.csv`, plus `pull-request.json` bound by digest. Intake admits it as a
`pvc` row. Map each hunk to head-side line ranges. The merge base moves to P09 with the base
scan.

**Acceptance.** Recorded HTTP fixtures: normal, fork, renamed file, deleted file, binary file,
too many files, too large a patch, 404, 401, redirect to another host, rate limit. Fixtures for
github.com and for an Enterprise Server `/api/v3` base. An unknown host makes no network call.
The PAT of one host is never sent to another host. The same `owner/repo` on two hosts gives two
repository identities. A custom CA bundle is used for its host only. The PAT never appears in a
log, an error or a stored row (a test scans them). One opt-in live test for each host type with
a configured test repository, skipped without a token.

### P02 — PR scan orchestrator (CLI)

**Work.** `pr_scan.py` and `veriflow pr-scan URL [--cwe ...] [--cwe-mode add|replace]`. Plan
the profiles from changed languages and effective CWEs. Run Joern with `scan_one`, run the
current LLM discovery and triage, add the relevance label and the location key, and write the
result JSON of section 7. Full snapshot scope in this slice. As built: Joern-to-Joern dedup
needs the same source and sink (two flows to one sink never share a decision); an LLM
candidate on a Joern sink with the same CWE merges into the Joern candidate. A language whose
supported CWEs are all `llm_only` has no scan attempt to anchor LLM discovery, so its discovery
is recorded as `not_run`; P06 adds a discovery-only attempt.

**Acceptance.** Monkeypatched Joern and replay model: one supported and one unsupported CWE;
`replace` with only unsupported CWEs gives `no_supported_cwe`; a candidate in the diff and one
outside it; two profiles that report the same location give one triage call; a stopped budget
stays visible. A fixture repository with a native acceptance script in a container.

### P03 — REST API, persistence and worker

**Work.** Migration `0013`, `veriflow serve`, one worker thread, all routes of section 6 except
`compare`, `usage` and the comment routes, token commands (`veriflow api-token-create`,
`api-token-list`, `api-token-disable`), idempotency, in-flight dedup and request-key reuse,
`wait_seconds`, cancel, rescan, startup recovery with resume in place, a golden OpenAPI file, and
an `api` extra (FastAPI, uvicorn).

**Acceptance.** `POST` returns in less than 300 ms with a slow fake worker. The same
idempotency key with a different body gives `409`. The same request key gives the existing run.
A repository outside the token's patterns gives `403` with no GitHub call. A killed worker
restarts and finishes the run with no duplicate model charge. `GET /result` before the end gives
`409`. Reports in every format.

### P04 — PR comments and model confidence

**Work.** `confidence` in the triage `Decision` and `PROMPT_VERSION` 4. The `pr_comments` table
(migration `0014`, or in `0013` if P03 is not merged yet). `pr_comment.py`: render the body with
the sanitizer, find the marker comment, create or edit, the newer-run rule, retries with
backoff. The `comment` request field, `comments_enabled` for each host, `may_comment` for each
token, and the two comment routes.

**Acceptance.** Recorded HTTP fixtures for create, edit, a comment by another user with the same
marker (ignored), a 403 for a PAT without write access, a rate limit, and a retry after a lost
response (no second comment). An older run after a newer one gives `skipped_newer_run`.
Sanitizer tests: HTML, `@mention`, `#123`, URLs, images, table pipes and over-long fields.
Model text never reaches the comment when the gate abstains. A body over the bound is cut with
a count. Golden Markdown bodies for zero candidates, `no_supported_cwe` and a mixed result.
A legacy replay without `confidence` gives `not_reported`.

### P05 — GitHub Action and developer guide

**Work.** `integrations/github-action/action.yml` and `veriflow_action.py`. The three triggers,
the `/veriflow scan` command parser, the author check, polling, the step summary, the outputs
and `fail-on`. OIDC authentication on the server for each configured host. A new push merges
into a queued run of the same PR and inputs (no `superseded` state; see section 9.1). The
developer guide `docs/guides/pr-scan-github-action.md`: setup with an
API token and with OIDC, fork pull requests and the `pull_request_target` warning, GitHub
Enterprise Server, self-hosted and GitHub-hosted runners, the PAT permissions, how to read the
comment, and what the comment does not claim.

**Acceptance.** Unit tests for the Action script with a fake API: each trigger builds the right
PR URL, an unknown command and a non-member author do nothing, a timeout and each `fail-on`
value give the documented exit code. OIDC tests with a local key: wrong audience, wrong issuer,
expired token, a `repository` claim for another repository. A push while a run is queued merges
into it; a push while a run is running gets a new run. One opt-in live run in a test repository on github.com, and on
an Enterprise Server host when one is available.

### P06 — Diff-scoped LLM discovery

**Work.** Selection policy `pr-diff-hunks-v1`: hunks with bounded context, ordered by the
markers of the effective CWEs. Add `target_cwes` to the packet and the prompt; reject proposals
outside `target_cwes`. Skip the call when no marker matches. Bump the discovery schema and
prompt versions. Dedup proposals against Joern candidates by location key.

**Acceptance.** Replay tests: a skip with zero calls; a proposal for a CWE outside the target
list is rejected; a proposal at a location that Joern also reported merges; packet bounds hold
for a large diff, and the deferred hunks are counted.

As built: a language with no planned profile gets a discovery-only scan attempt (engine
`llm_discovery_only`, profile `llm-only`, no coverage claim), so `llm_only` CWEs now run. The
targets of a language are its supported CWEs with an LLM route. Off-target and `CWE-Other`
proposals are dropped and counted (`off_target_proposals`), not a reason to reject the whole
reply. The CSV pipeline's discovery path is unchanged.

### P07 — Triage cost controls

**Work.** Evidence digest and the `triage_cache` table; the cache lookup in front of
`prepare_triage`; the gate runs again on each hit. Request body order for prefix caching and the
Anthropic `cache_control` mark (`PROMPT_VERSION` change). Report provider cached-token counts
when the provider returns them. Optional discovery and triage model split. `GET /usage`.

**Acceptance.** Two pushes with one unchanged flow: the second push makes no call for it. A
cached decision that fails the gate on the new bundle abstains. A moved excerpt is a cache miss.
A changed model config is a cache miss. The cost totals reconcile with `triage_calls`.

As built: the cache key normalizes the whole bundle (not the request body) and adds the model
config, adapter identity, prompt and gate versions and the review policy. A hit goes through
the same `_finish` checks and gate with zero usage; it needs no budget and no request allowance.
The cache is shared by every repository on the state directory: identical evidence reuses one
decision. Prompt caching is opt-in per model config (`prompt_cache` with explicit cache
prices), so `PROMPT_VERSION` stays 4 and unset fields stay out of config digests. The
discovery/triage model split already exists as two configs (`advisory_config`,
`discovery_config`).

### P08 — Scope and latency

**Work.** Diff-closure scope from the tree-sitter index, with depth and file bounds. The CPG
cache by scope digest. The combined one-JVM script for all selected profiles of a language. The
overlap of scan and triage. Record `stage_seconds` for each run, and add a timing summary to the
result.

**Acceptance.** Native fixtures: a cross-file flow inside the closure is found; a flow through a
file outside the bound is reported as a scope gap, not as absent. Combined-script output equals
the output of separate profile runs on every profile fixture. Measure on at least three real
pull requests of different sizes, and record cold and warm times for each stage in the slice
note. Do not claim a latency target that was not measured.

As built (measurement first): on the Java fixture with Joern 4.0.625 on the host, the shared
CPG build took about 5.5 s and each profile's analyze about 3 s, mostly JVM start and script
compile. So P08 builds the one-JVM batch: the first profile of a language builds the shared CPG,
and one batch JVM runs the queries of the other batchable profiles (no hooks; not C# or Rust).
Six Java profiles went from 24.9 s to 12.4 s with identical native output. The diff-closure scope
and the CPG cache by scope digest move to P09. The tree-sitter index does not resolve symbols to
files for every Joern language, so a correct closure is a large and risky change. A scope digest
also changes with almost every push to that language. Both must first show their value on a
real large repository. The overlap of scan and triage is not used by the PR path yet. The
measurement on three real pull requests is still open: it needs PR links and a PAT.

### P09 — Conditional improvements

Start each item only when the P08 measurement shows that it is worth the work:

- A warm Joern server pool, if JVM start is a large share of the time. After the P08 batch, each
  language still pays two JVM starts (prepare and the first analyze) and one batch start.
- The diff-closure scope from a per-language symbol index, with depth and file bounds, and the
  CPG cache by scope digest (moved from P08), once a large repository shows the CPG build
  dominating.
- The first profile in the batch too, with a prepare-only step, which saves one more analyze JVM.
- A base-snapshot scan and the `pre_existing` label, with the base result cached by base SHA.
- `GET /pr-scans/{id}/compare/{other}` and the delta to the previous push in the result.
- An outbound webhook when a run is final.

### P10 — Container and operator guide

**Work.** A container image for `veriflow serve` with a pinned Joern. An operator guide
`docs/guides/pr-scan-api.md`: PAT scope, token patterns, default CWEs, budgets, limits.

**Acceptance.** Container acceptance on fixture pull requests in a restricted network, with
only the configured GitHub hosts allowed for acquisition.

As built: `containers/Containerfile.pr-scan-api` on the Joern base with
`containers/requirements-api.lock`; suite `pr-scan-api` (6 cases) runs with `--network=none`
against a fake GitHub Enterprise Server over HTTPS on loopback. In that container nothing but
loopback exists, which is stricter than "only the GitHub hosts". The operator guide covers the
image, network egress, limits, backup, upgrade and tokens.

## 12. Decisions for the operator

These change the design. The plan uses the recommended value until the operator decides.

1. **Repository scope for API callers** (recommended: an allowed pattern list for each token,
   empty by default). The alternative is "every repository the PAT can read".
2. **Triage scope** (recommended: `in_diff` and `touches_diff` only). The alternative triages
   every candidate in the scope, at a higher cost.
3. **Scope mode** (recommended: `diff-closure` default, `full` on request).
4. **Synchronous wait** (recommended: `wait_seconds` default 0, maximum 60).
5. **Model providers and default budget for each request.**
6. **GitHub hosts** — decided: P01 supports github.com and GitHub Enterprise (Server and
   Cloud with data residency), with one PAT for each configured host.
7. **Comment identity** — decided: the host's PAT writes the comment. A GitHub App is an
   alternative for later: a bot author, short-lived tokens and access for each installation.
8. **Action authentication** — decided: GitHub Actions OIDC. API tokens stay for other callers.
9. **API reachability** for runners (recommended: decide for each host; a self-hosted runner
   for Enterprise Server, an internet endpoint with TLS for github.com).
10. **Default `fail-on`** — decided: `never`, so the scan informs and does not block.

Slice order: P00 → P01 → P02 → P03 → P04 → P05 → P06 → P07 → P08 → P09 → P10. After P05,
developers can use the Action; P06–P08 then reduce cost and latency.
