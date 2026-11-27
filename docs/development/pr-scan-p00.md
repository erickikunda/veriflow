# PR scan P00 — CWE catalog and effective CWE resolution

Plan: [PR scan implementation plan](../plans/pr-scan-implementation-plan.md), slice P00. Date:
27 November 2026. Baseline: `22fac24` (fleet F03). Status: pure resolution and route lookup,
with a CLI view. **No GitHub access, no PR scan, no API route and no model call exist yet**; P01
adds GitHub acquisition, P02 the orchestrator, P03 the API.

## What was added

- `src/veriflow/profiles/joern-packaged.json` — `cwe_scope` filled for the seven packaged
  profiles that had `null` but a clear CWE in their rule: Java `default` and C# `default`
  (CWE-89), `python-flask-system-v1`, `go-http-shell-v1`, `rust-env-shell-v1`,
  `c-family-argv-system-v1` (CWE-78), `express-request-eval-v1` (CWE-94). The seven explicit
  lookup-feasibility `default` profiles keep `null`. New scans of the changed profiles record
  `cwe_scope` in their scan report; earlier reports do not change.
- `src/veriflow/profiles/pr-scan-cwes.json` — nine CWE entries (22, 78, 79, 89, 94, 502, 601,
  611, 918), each with a name and an `llm_discovery` flag. All nine are `true`.
- `src/veriflow/pr_scan_cwes.py`:
  - `normalize` — `89`, `cwe-89`, `CWE-089`, `CWE89` become `CWE-89`. A malformed value gives
    `Malformed CWE identifier in {field}[{index}]`; the error does not repeat the value.
  - `resolve(defaults, requested, mode)` — `add` (default) or `replace`; sorted by number, no
    duplicates, at most 64. `replace` with no requested CWE is an error.
  - `routes(store)` — CWE → language → profile routes, read from the effective profile
    catalog (packaged and runtime), never hand-copied.
  - `support(effective, languages, store)` — one row for each CWE and changed language with
    `deterministic_and_llm`, `deterministic_only`, `llm_only` or `unsupported` (reason
    `cwe_not_in_catalog` or `no_route_for_language`); `unsupported_cwes`; `supported_cwes`.
    With no changed language, each CWE gets one `no_changed_source` row and none is called
    unsupported.
  - `catalog_summary(store)` — every CWE with a route.
- `veriflow cwes` — prints the catalog. With `--default-cwe`, `--cwe`, `--cwe-mode` or
  `--language` (each repeatable), it prints the resolution and the support rows. It runs no
  tool and works before `veriflow init` (packaged profiles only).
- `tests/test_pr_scan_cwes.py` — 30 tests.
- `tests/fixtures/joern-profile-golden.json` — regenerated: nine bindings change from
  `"cwe_scope": "<absent>"` to their CWE list (five CWE-78, two CWE-89, two CWE-94). No other
  field changed.

## What passed

- `uv run pytest`: 1773 passed, 86 skipped (PostgreSQL fleet tests without a database URL).
- `uv run ruff check .` and `uv run ruff format --check .`.

## Rules

- A route is a scan path that can select candidates. It is not coverage of the CWE, and a CWE
  with a route can still have zero candidates for a vulnerable change.
- `llm_only` means that LLM discovery accepts the CWE for the language. The exploratory gate
  checks citations and quotes only; it does not prove a flow.
- Language names are taken as given. A language that VeriFlow does not scan (for example
  `kotlin`) gives `unsupported` rows with `no_route_for_language`.

## Non-claims

- The `llm_discovery` flags are a reviewed policy choice, not a measured detection rate.
- The filled `cwe_scope` values name the CWE family of each bounded pattern. They do not widen
  any query, and they do not change a review policy or an advisory status.

## Next step

P01 — GitHub PR resolution and acquisition, for github.com and GitHub Enterprise.
