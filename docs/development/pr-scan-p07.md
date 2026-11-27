# PR scan P07 — Triage cost controls

Plan: [PR scan implementation plan](../plans/pr-scan-implementation-plan.md), slice P07. Date:
27 November 2026. Baseline: `79a380e` (P06). Status: identical evidence reuses a stored model
decision, which the gate checks again; prompt caching is available as an opt-in; cache tokens
are reported and priced; `GET /v1/usage` exists. **No diff-closure Joern scope or latency
measurement exists yet** (P08).

## What was added

- Migration `0015`: `triage_cache` (`evidence_sha256` → `call_id`).
- `src/veriflow/triage.py`:
  - `evidence_sha256` — SHA-256 over the bundle with `run_id`, `repo_id`, `snapshot_id`,
    `attempt_id`, `candidate_fingerprint`, `bundle_id` and `sarif_sha256` removed at every depth,
    plus the config identity, adapter identity, `PROMPT_VERSION`, `GATE_VERSION`, review policy
    and preflight. Paths, line numbers and source text stay, so moved or changed code misses.
  - `_prepare(..., cache=True)` — after the degraded-evidence checks and before the request
    limit and budget, a cache entry whose call has a decision is a hit: a `TriageCall` row with
    `source: cache`, `cached_from`, no reservation; `PendingTriage.cached` holds the decision.
  - `cached_reply` — the decision as a zero-usage reply. `finish_triage` runs the same
    citation, rationale, gate and degraded-evidence checks as for a live reply.
  - `_finish` caches a provider decision (not a hit, not `reservation_exceeded`) under its
    digest, once.
  - `counted_requests` leaves cache hits out, so they use no request allowance.
  - `usage_cost` — OpenAI: cached tokens at the cache-read price when configured, else at the
    full input price; Anthropic: input, cache read, cache write and output, or `None` (full
    reservation kept) when cache tokens have no configured price.
- `src/veriflow/models.py`:
  - `Usage.cached_input_tokens`, `Usage.cache_write_tokens` (left out of dumps when `None`);
    the OpenAI parser reads `input_tokens_details.cached_tokens`; the Anthropic parser keeps
    cache tokens in place of returning no usage.
  - `ModelConfig.prompt_cache`, `cache_read_micro_usd_per_1k`, `cache_write_micro_usd_per_1k`.
    Prompt caching needs OpenAI or Anthropic and explicit prices. Unset fields are left out of
    `model_dump`, so existing config digests and request keys do not change.
  - `evidence_text` — with prompt caching, the requirements come before the bundle; Anthropic
    gets two breakpoints (the instructions, and the instructions plus requirements).
- `src/veriflow/csv_pipeline.py` — `PipelineOptions.verdict_cache` (default `false`). A hit is
  finished on the triage thread with no provider call and counted as `cache_hits`.
- PR scan: `--verdict-cache/--no-verdict-cache` (CLI, default on) and service
  `verdict_cache` (default `true`). Result `triage.source` is `model` or `cache`, with
  `cached_from`; `llm` adds `cache_hits`, `cached_input_tokens`,
  `discovery_charged_micro_usd`, `charged_micro_usd`. The PR comment lists cache-sourced rows.
- `GET /v1/usage?from=&to=` — the token's finished scans by UTC day (up to 93 days): runs,
  reused runs (no cost), triage and discovery calls, cache hits, tokens, recorded charges.
- `tests/test_pr_scan_cache.py` — 13 tests; the Anthropic cache-usage test now checks that an
  unpriced cache write keeps the reservation.

## What passed

- `uv run pytest`: 1990 passed, 87 skipped.
- `uv run ruff check .` and `uv run ruff format --check .`.

## Non-claims

- The cache is shared across repositories on one state directory; identical evidence reuses
  one decision. That is the intended saving, and it shares decisions, not source.
- Prompt caching and the cache prices have not been tried against a live provider. Whether a
  provider caches a prefix this short is the provider's decision; it is not measured.
- `GET /v1/usage` reports charges that VeriFlow recorded from provider usage, not an invoice.

## Next step

P08 — scope and latency: the diff-closure scope, the CPG cache by scope digest, one JVM for each
language, and measurements on real pull requests.
