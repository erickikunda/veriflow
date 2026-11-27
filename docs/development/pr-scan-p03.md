# PR scan P03 — REST API, persistence and worker

Plan: [PR scan implementation plan](../plans/pr-scan-implementation-plan.md), slice P03. Date:
27 November 2026. Baseline: `52b79f5` (P02). Status: `veriflow serve` queues PR scans in SQLite
and runs them on one local worker thread. **No PR comment, GitHub Action, OIDC, verdict cache
or diff-closure scope exists yet**; P04 adds comments.

## What was added

- Migration `0013`: `api_tokens`, `pr_scan_requests`, `pr_scan_events` (ORM models in
  `persistence.py`).
- `src/veriflow/pr_scan_config.py` — an optional `service` section: model configs and replays,
  Joern and Rust homes, `budget_micro_usd` (required), `max_requests` (200), triage
  concurrency (4), timeouts, heap, `max_queue_depth` (100), `max_wait_seconds` (60).
- `src/veriflow/pr_scan_service.py` (no FastAPI import):
  - tokens: `vfpr_` + 32 random bytes, SHA-256 stored, lowercase `host/owner/repo` patterns
    (`owner`/`repo` may be `*`; owner `*` needs repo `*`), `may_comment`, a per-minute rate
    limit (in memory), disable;
  - `submit` — no network call. Order: idempotency key (same body → same run; different body →
    `409`), then in-flight dedup (same repository, number, effective CWEs, triage scope and
    service config while queued or running), then the queue cap (`503`), then insert;
    `wait_seconds` waits on a condition the worker signals;
  - the worker claims the oldest queued row, runs `scan_pull_request` in
    `<state>/pr-scans/<run_id>` and records the state, error, result digest and events
    (`queued`, `started`, `acquired`, `reused`, `cancel_requested`, `cancelled`, `finished`,
    `requeued_after_restart`);
  - request-key reuse: after the PR metadata is read and before the archive is downloaded, a
    finished run with the same host/owner/repo, number, head and base SHA, effective CWEs,
    triage scope and config digest is reused (`reused_from`), with no archive download and no
    model call;
  - cancel: a queued run ends `cancelled`; a running run stops at the next check (after
    acquisition, after import, after scan and discovery); calls in flight finish;
  - recovery: `running` rows go back to `queued` at start and resume in place;
  - views: status with the last step, result (digest checked), events with a cursor,
    candidate detail (bundle and triage history), reports, history filtered by token scope,
    preview (PR metadata only), config, ready.
- `src/veriflow/pr_scan.py` — `ScanHooks` (`on_resolved`, `on_run`, `check_cancel`),
  `ScanCancelled`, `resume=True` (reuse a finished acquisition; move a failed one aside),
  `run_id` for the API ID, `veriflow_run_id` for the intake run, and `pull_request.repo_id`.
- `src/veriflow/github_pr.py` — `acquire_pull(..., pull=)` accepts metadata already resolved,
  and checks that it names the same pull request.
- `src/veriflow/pr_scan_api.py` — FastAPI routes under `/v1` (14 paths). Validation errors name
  fields and never repeat values (FastAPI's default handler would). A declared body over 64 KiB
  gives `413`. Every response has `X-Content-Type-Options: nosniff` and `Cache-Control:
  no-store`; non-JSON reports download as attachments with `Content-Security-Policy: sandbox`.
  Another token's run is `404`, not `403`.
- CLI: `serve`, `api-token-create`, `api-token-list`, `api-token-disable`.
- `pyproject.toml` — an `api` extra (FastAPI, uvicorn); `uv.lock` changed by metadata only.
- `tests/fixtures/pr-scan-openapi-v1.json` and `tests/pr_scan_openapi_golden.py --write`.
- `docs/guides/pr-scan-api.md` — the P03 operator baseline.
- Four older migration tests and the table list in `test_intake.py` now know the new tables.

## What passed

- `uv run pytest`: 1883 passed, 87 skipped. `tests/test_pr_scan_api.py` has 24 tests, through an
  in-process ASGI caller and one real uvicorn socket.
- `POST` answers in less than 300 ms with no worker running, both in process and over the
  socket, and makes no GitHub call.
- Restart: a run marked `running` after its model call resumes on attempt 2, reads the archive
  once in total, and makes no second model call.
- `uv run ruff check .` and `uv run ruff format --check .`.

## Non-claims

- One worker thread; one scan at a time. The latency of a scan is not measured here (P08).
- The rate limit lives in process memory; a restart resets it.
- `/v1/ready` checks that each PAT is present and well formed; GitHub is not asked.
- A chunked request body is not bounded by the API; bound it at the reverse proxy.
- The PR-level Markdown/HTML view is not built; profile reports are served as they are.

## Next step

P04 — PR comments and model confidence.
