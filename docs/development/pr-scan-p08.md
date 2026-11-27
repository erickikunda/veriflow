# PR scan P08 — Scope and latency (batched profiles and timings)

Plan: [PR scan implementation plan](../plans/pr-scan-implementation-plan.md), slice P08. Date:
27 November 2026. Baseline: `ac3964c` (P07). Status: the profiles of one language after the
first run their queries in one Joern JVM against the shared CPG, and the result gives seconds by
stage. **The diff-closure scope and the CPG cache by scope digest are not built; they moved to
P09 after measurement. No real pull request has been measured.**

## Measurement first

Host, not the restricted container: macOS arm64, Temurin JDK 22.0.2, Joern 4.0.625 from
`work/joern-v4.0.625/joern-cli`, the `joern-java/vulnerable` fixture (3 files), replay triage.

| Run | Total | Shared CPG build | Analyze per profile | Notes |
|---|---|---|---|---|
| 1 profile (CWE-89) | 8.8 s | 5.5 s | 3.2 s | P02 acceptance, before P08 |
| 6 Java profiles, separate | 24.9 s | 5.5 s (once) | 2.9–4.1 s each | `share_cpg` already on |
| 6 Java profiles, batched | 12.4 s | 5.3 s | 3.3 s (first) + 3.4 s (batch of 5) | P08 |
| Batch script alone, 6 queries | 3.7 s | — | — | output identical to each separate run |

On this small fixture, JVM start and script compile dominate each analyze. A CPG build of 5.5 s
for three files is also mostly JVM start. Real repositories will move more time into the CPG
build and the queries; those numbers are still to be measured.

## What was added

- `src/veriflow/joern_batch.py`:
  - `batchable(binding)` — a packaged-shape query (`@main def exec(cpgFile: String, outFile:
    String) = {` … `}`), no hooks, language not C# or Rust.
  - `script(queries)` — one `@main` that loads the CPG once and runs each query body as `qN`,
    with a local no-op `importCpg`; a query that throws writes `qN.error`, and the next one runs.
  - `run_batch` — checks the shared CPG digest before and after, runs `joern --script` as stage
    `batch_analyze` (timeout: query timeout × profiles, at most 3600 s), and returns a
    precomputed output for each query that wrote one. A failed batch returns none.
- `joern.discover(..., precomputed=)` — the `analyze` stage takes the batch output only when
  the shared CPG digest and this profile's query digest match and no endpoint file is used. The
  attempt records `batched_analysis` (batch script digest, batch directory, CPG digest), or
  `batched_analysis_rejected` and runs analyze as before. Normalization and verification do not
  change. `joern_pipeline.scan_run` and `csv_pipeline.scan_one` pass `precomputed` only when it
  is set, so the CSV path does not change.
- `src/veriflow/pr_scan.py`:
  - `scan_planned` — for each language: scan the first profile; batch the other batchable
    profiles that need a new scan when there are at least two; then scan each other profile
    with its batch output or on its own. One batch step `batch {language}` is logged.
  - `timing` — seconds for `acquire`, `import`, `scan` (profiles and batch), `llm_discovery`,
    `triage`, `export` in `result.timing`.
- `--batch-profiles/--no-batch-profiles` (CLI, default on) and service `batch_profiles`
  (default `true`).
- `scripts/validate_joern_pr_scan.py` — a fifth case, `batched-profiles` (three Java profiles,
  one batch); the `joern-pr-scan` suite expects 5 cases.
- `tests/test_joern_batch.py` — 13 tests; the shared fake Joern stage in `test_pr_scan.py` now
  answers `batch_analyze`.

## What passed

- `uv run pytest`: 2003 passed, 87 skipped.
- `uv run ruff check .` and `uv run ruff format --check .`.
- `scripts/validate_joern_pr_scan.py` with real Joern on the host: all 5 cases pass
  (`in-diff` 9.8 s, `outside-diff` 8.1 s, `fixed` 8.1 s, `batched-profiles` 11.7 s,
  `unsupported-only` 0.0 s). This is the first native run of the P02 cases; it is a host run,
  not the restricted container suite.

## Moved to P09, with reasons

- **Diff-closure scope.** The tree-sitter index is mostly Python AST; it does not resolve
  symbols to files for each Joern language, so a correct closure needs a per-language symbol
  index. A wrong closure silently drops cross-file flows. It is worth that risk only when a real
  large repository shows the CPG build dominating.
- **CPG cache by scope digest.** With a full-language scope, almost every push changes the
  digest, so hits would be rare. It becomes useful with a closure scope.
- **Overlap of scan and triage** in the PR path: not used yet.

## Still open in P08's acceptance

- Measurement on at least three real pull requests of different sizes, cold and warm. It needs
  PR links and a PAT for their host.

## Non-claims

- No latency target is claimed. The numbers above are from one small fixture on one host.
- The batch output equals the separate output on this fixture; other profiles are covered by
  the digest checks and the fallback, not by a native comparison each.

## Next step

Measure real pull requests (needs input), then P09 or P10.
