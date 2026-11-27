# PR scan P06 — Diff-scoped LLM discovery

Plan: [PR scan implementation plan](../plans/pr-scan-implementation-plan.md), slice P06. Date:
27 November 2026. Baseline: `7c587b3` (P05). Status: PR-scan LLM discovery sends the changed
hunks for the target CWEs, skips the call when no hunk has a marker, and also runs for languages
that have no deterministic profile. **No verdict cache, prompt caching or diff-closure Joern
scope exists yet** (P07, P08).

## What was added

- `src/veriflow/llm_discovery.py`:
  - `DiffDiscoveryPacket` — a subclass of `DiscoveryPacket` with selection policy
    `pr-diff-hunks-v1`, `target_cwes` (1–64) and `deferred_hunks`. The base packet and the CSV
    pipeline's discovery path do not change.
  - `PR_PROMPT_VERSION = "llm-discovery-pr-1"` and `PR_INSTRUCTIONS` (the base instructions,
    plus: the excerpts are changed regions with context; propose only `target_cwes`; never
    `CWE-Other`). Replay and live request digests use the prompt version of the packet.
  - `on_target` — proposals outside `target_cwes` (and `CWE-Other`) are dropped and counted as
    `off_target_proposals`; the other proposals of the reply still count.
  - `build_diff_packet` — for each changed head file of the language: its hunks with 8 lines of
    context, merged, split into excerpts of at most 80 lines and 8 192 characters (a longer line
    is skipped); a file with an unavailable or unparsed patch is taken whole, in chunks. Each
    excerpt counts the target markers in its text. Excerpts with no marker are left out, except
    for a target CWE that has no markers. The top `max_excerpts` (8) by marker count are kept,
    within 56 KiB; the rest are `deferred_hunks`.
  - `run_diff_discovery` — `skipped_no_marker` with no call and no ledger row when no excerpt is
    marked; with `skip=False`, all changed hunks are sent instead.
- `src/veriflow/profiles/pr-scan-cwes.json` — `markers` for each of the nine CWEs
  (lowercase substrings, for example `executequery` is matched by `execute`); `pr_scan_cwes.
  markers(cwes)`.
- `src/veriflow/pr_scan.py`:
  - `discovery_targets` — language → supported CWEs with an LLM route;
  - `discover_diff` — one pass per language with key
    `pr-discovery:{attempt}:{digest of config and targets}`, the provider breaker, and the
    candidate count refreshed on the anchor;
  - `discovery_only_attempt` — when a language has no usable scan attempt, a `ScanAttempt`
    with engine `llm_discovery_only`, profile `llm-only`, status `completed`, no SARIF and
    `coverage_verified: false`. Its candidates are labelled, deduplicated, triaged with the
    exploratory gate and exported like the others.
- `veriflow pr-scan --llm-discovery-always` and service setting
  `discovery_skip_without_marker` (default `true`) turn the skip off.
- `tests/test_pr_scan_discovery.py` — 9 tests; the P02 discovery test now replaces
  `run_diff_discovery`.

## What passed

- `uv run pytest`: 1976 passed, 87 skipped.
- `uv run ruff check .` and `uv run ruff format --check .`.

## Non-claims

- Markers are broad substrings chosen by review, not a measured filter. A hunk without a
  marker can still hold a weakness; the skip is recorded as a coverage gap.
- Discovery sees changed hunks and their context only, not callers or callees in other files.
- No live model call; the tests use replay replies.
- The token saving is not measured yet; P08 records it on real pull requests.

## Next step

P07 — triage cost controls: the verdict cache, prompt prefix caching and `GET /usage`.
