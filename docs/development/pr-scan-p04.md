# PR scan P04 — PR comments and model confidence

Plan: [PR scan implementation plan](../plans/pr-scan-implementation-plan.md), slice P04. Date:
27 November 2026. Baseline: `97bc63c` (P03). Status: an API scan can create or edit one
sanitized comment on its pull request, and triage asks the model for a confidence level. **No
GitHub Action or OIDC exists yet**; P05 adds them.

## What was added

- `src/veriflow/models.py` — `Decision.confidence` (`low`, `medium`, `high`, or `None` for a
  legacy reply). The wire schema makes the field required with those three values, and the
  instructions ask for it as uncalibrated. `PROMPT_VERSION` 3 → 4, so earlier request digests
  stay with version 3. No gate reads the field. The result shows `not_reported` for a reply
  without it.
- Migration `0014`: `pr_comments` (one row for each `host/owner/repo#number`: comment ID and
  URL, last run, its creation time, head SHA, body digest) and `comment_state`, `comment_url`
  on `pr_scan_requests`.
- `src/veriflow/pr_comment.py`:
  - `render(result, run_id)` — the marker `<!-- veriflow:pr-scan:{repository}#{number} -->`,
    the state, the notice, head, CWEs, unsupported CWEs, run ID; a table of triaged
    candidates (gate-passed first, then `needs_review`, `likely_false_positive`); one
    `<details>` block each; a failure line for a failed scan; counts of untriaged reasons and
    coverage-gap kinds; model use. At most 60 000 characters, with "N more triaged
    candidates are in the full result".
  - A row whose triage did not pass the gate shows `abstained (evidence gate)`, no assessment
    and no confidence, and its block leaves the model text out.
  - `safe_text` — collapse whitespace, bound the length (explanation 2 000, counterevidence
    1 000), HTML-escape, Markdown-escape, and turn mentions, issue references
    (`#12`, `owner/repo#3`, `GH-1`), URLs and 7–64 hex characters into code spans.
  - `publish` — reads the PAT user (`GET /user`), edits the comment that the PAT user wrote
    with the marker (by stored ID, else by listing up to 30 pages), or creates one. A comment
    by another author with the same marker is ignored. A retry after a lost create response
    finds the comment, so there is never a second one. `403` on a write is "may not write".
- `github_pr.HttpClient.send(method, url, headers, data, …)`; `get` uses it.
- `pr_scan_config.Host.comments_enabled` (default `false`).
- `pr_scan_service.py` — the request field `comment`; `403 comment_not_allowed` unless the host
  enables comments and the token has `may_comment`; `comment` is part of the in-flight dedup
  key. After a final scan with a result, the worker posts: up to 3 attempts with 1 s and 2 s
  waits, no retry after "may not write". A run never replaces the comment of a newer run of the
  same PR (`skipped_newer_run`); a cancelled run posts nothing (`skipped_cancelled`). States
  and URL are on the run view and in `comment_*` events; the result file does not change.
- Routes: `GET /v1/pr-scans/{run_id}/comment`, `POST /v1/pr-scans/{run_id}/comment` (`409`
  unless final with a result), `GET /v1/pr-scans/{run_id}/summary` (the Markdown as a download).
- `tests/test_pr_comment.py` — 27 tests; golden bodies in `tests/fixtures/pr-comment/`
  (`zero-candidates`, `no-supported-cwe`, `mixed`, `failed`), rewritten only with
  `VERIFLOW_WRITE_GOLDEN=1`.

## What passed

- `uv run pytest`: 1910 passed, 87 skipped.
- `uv run ruff check .` and `uv run ruff format --check .`.

## Non-claims

- The model confidence is model-reported and uncalibrated. Nothing measures it yet.
- The fake GitHub answers the documented comment endpoints; no live comment has been written.
- "Newer run" means a run created later for the same pull request, not a later head commit.
- In the service-flow test, the Spring review gate rejects the fake reply's citations, so that
  comment correctly hides the model text; the sanitizer is checked by its own tests.

## Next step

P05 — GitHub Action and developer guide, with OIDC.
