# PR scan P02 — PR scan orchestrator (CLI)

Plan: [PR scan implementation plan](../plans/pr-scan-implementation-plan.md), slice P02. Date:
27 November 2026. Baseline: `4ceb5bc` (P01). Status: one command takes a pull request from
acquisition to a candidate result JSON. **No API, queue, comment, verdict cache or diff-scoped
scan exists yet**; P03 adds the API.

## What was added

- `src/veriflow/pr_scan.py` — `scan_pull_request(store, pr_url, config, options, output, *,
  cwes, cwe_mode, triage_scope)`:
  1. Resolve the CWE set and check the host classification against the model configs, before
     any network call. Run the CSV pipeline `preflight`.
  2. `acquire` — P01 `acquire_pull` into `output/acquisition`.
  3. `import` — intake with a key from the receipt and the directory, so a resumed scan of the
     same directory reuses the import.
  4. `plan` — languages of changed head files; `pr_scan_cwes.support`; profiles whose
     `cwe_scope` meets a supported CWE, in catalog order. LLM discovery only for languages with
     a supported CWE that LLM discovery accepts.
  5. `scan_profiles` and `discover` from the CSV pipeline, unchanged.
  6. `label` — one row per candidate: origin, CWE (the profile's single `cwe_scope`, or the
     proposal's CWE), flow locations from the pinned SARIF, relevance (`in_diff`,
     `touches_diff`, `outside_diff`), `location_key` (CWE + source and sink path and line text)
     and `sink_key`.
  7. Dedup: Joern rows merge only with the same source and sink; an LLM row merges into a
     Joern row with the same CWE and sink. Joern rows lead.
  8. Triage only the leaders whose CWE is supported and, with `triage_scope=relevant`
     (default), whose relevance is `in_diff` or `touches_diff`. Others get
     `not_requested` with `outside_effective_cwes` or `outside_diff`; duplicates get
     `duplicate` and the leader's ID.
  9. Export the CSV pipeline reports under `output/reports`, and write `output/result.json`.
- Result fields: `pull_request`, `cwes` (default, requested, mode, effective, supported,
  unsupported, support rows), `scope`, `profiles`, `stages` (seconds for each step),
  `candidates` (with `triage`: state, disposition, `model_assessment_unverified`,
  `model_confidence_unverified` (`not_reported` until P04), `explanation_unverified`,
  `counterevidence_unverified`, gate, usage, call ID), `llm` (calls, tokens, micro-USD),
  `coverage_gaps`, `limitations`, `reports`, `security_verdict: not_adjudicated`, `notice`.
- `coverage_gaps` kinds: `changed_file_list_incomplete`, `file_omitted`,
  `file_omitted_unlisted`, `patch_not_parsed`, `unsupported_cwe`,
  `cwe_unsupported_for_language`, `profile_not_scanned`, `triage_incomplete`,
  `llm_discovery_not_completed`. Any gap gives `completed_with_gaps`.
- `veriflow pr-scan PR_URL OUTPUT --config --advisory-config --joern-home [--cwe ...]
  [--cwe-mode] [--triage-scope] [--llm-discovery ...] [--no-unmetered --budget-micro-usd]`;
  `--triage-concurrency` defaults to 4. Exit code 1 when the state is `failed`.
- `csv_pipeline.py` — `triage_candidates`, `triage_profile` and `TriageStage.add` accept an
  optional `only` set of fingerprints. The CSV path passes none, so its calls do not change.
- `bundles.py` — `pinned_sarif(store, attempt)`, factored out of `_build_bundle` with the same
  path and digest checks.
- `scripts/validate_joern_pr_scan.py`, `containers/Containerfile.joern-pr-scan`, suite
  `joern-pr-scan` (4 cases) in `scripts/validate_container.py`, and a section in the container
  operator guide.
- `tests/test_pr_scan.py` — 19 tests.

## What passed

- `uv run pytest`: 1859 passed, 87 skipped.
- `uv run ruff check .` and `uv run ruff format --check .`.
- A host dry run of the acceptance script with the fake Joern stage: `in-diff`,
  `outside-diff` and `unsupported-only` pass. `fixed` fails there, as expected, because the
  fake stage returns the vulnerable flow for every input.

## Not run

- **The container suite `joern-pr-scan` has not run.** No VeriFlow image exists on this
  machine. Run it with the commands in the container operator guide.
- No live GitHub or live model call.

## Non-claims

- The scan covers the full head snapshot for the planned languages, not the diff closure
  (P08).
- Relevance compares flow locations with GitHub's changed head lines. A flow that the change
  affects through a line it does not touch is `outside_diff` and is not triaged by default.
- A repeated scan of the same head is a new run with new model calls; the verdict cache is P07.
- A language whose supported CWEs are all `llm_only` has no scan attempt to anchor LLM
  discovery, so discovery is not run for it and the gap is recorded.

## Next step

P03 — REST API, persistence and worker.
