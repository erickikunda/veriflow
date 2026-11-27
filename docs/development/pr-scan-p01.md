# PR scan P01 — GitHub PR resolution and acquisition

Plan: [PR scan implementation plan](../plans/pr-scan-implementation-plan.md), slice P01. Date:
27 November 2026. Baseline: `693da17` (P00). Status: one pull request becomes an intake-ready
head snapshot with its changed files and head-side line ranges, for github.com and GitHub
Enterprise. **No scan, API route, comment or model call exists yet**; P02 adds the orchestrator.

## What was added

- `src/veriflow/pr_scan_config.py` — the operator PR-scan configuration (`schema_version`,
  `default_cwes`, `hosts`, `limits`):
  - each host has `web_host`, optional `api_base` and `archive_hosts`, exactly one of
    `token_env` and `token_file`, optional `ca_bundle` and `proxy`, `owner` and
    `classification`. A `token` field is refused, so a PAT cannot be put in the file;
  - defaults: github.com → `https://api.github.com` and `codeload.github.com`; Enterprise
    Server → `https://{host}/api/v3` and `{host}`, `codeload.{host}`; Enterprise Cloud
    (`{sub}.ghe.com`) → `https://api.{sub}.ghe.com` and `{sub}.ghe.com`, `codeload.{sub}.ghe.com`;
  - limits: 3000 changed files, 8 MiB patch, 16 MiB API response, 256 MiB archive, 2 GiB
    expansion, 50 000 members, 20 000 files, 5 MiB for each file, 512 MiB source, 30 s request,
    300 s download; `on_limit` `fail` (default) or `truncate`;
  - `read_config` errors name fields, never values; `read_token` errors name the host and the
    variable, never the token.
- `src/veriflow/github_pr.py`:
  - `parse_pr_url` — only `https://{configured host}/{owner}/{repo}/pull/{n}`, with an optional
    `/files`, `/commits` or `/checks`. No user information, port, query or fragment. An unknown
    host fails before any network call. The error never repeats the URL.
  - `PullRef.identity` is the case-folded `host/owner/repo`; `repo_id` is a readable prefix plus
    12 hex characters of its digest, so the same `owner/repo` on two hosts is two repositories.
  - `HttpClient` — HTTPS only, redirects refused, the host's CA bundle and proxy only. It does
    not read proxy settings from the environment.
  - `resolve_pull` — the pull request, then the file list (100 per page), then the pull request
    again; a changed head SHA is refused. The base repository must be the URL's repository.
  - `changed_lines` — `added` head lines, `deleted_before` (the head line after a removal, so a
    removed guard marks the code after it) and `hunks`. A patch that does not parse gives
    `patch_state: unparsed`; a file with no patch (binary or too large) gives `unavailable`.
  - `fetch_archive` — the tarball of the head SHA from the base repository. A redirect is
    followed once, only to HTTPS on an `archive_hosts` name with no port or user information,
    and without the `Authorization` header.
  - `repack` — strips GitHub's top directory into a stored ZIP. Links, special files, Git LFS
    pointers and files over the size limit are omitted and recorded. Traversal, `.git` paths,
    a second top directory and paths that differ only in case are refused.
  - `acquire_pull` — writes `source.zip`, `pull-request.json`, `acquisition.json` and
    `input.csv` into a new directory. Each changed head file must be in the archive or in the
    omissions. On failure only a `failed` receipt remains.
- `src/veriflow/acquisition_provenance.py` — receipt kind `github_pr`. It records file and byte
  counts, an inventory digest over `(path, size, sha256)`, the first 500 omissions and the total,
  so the receipt stays under the 1 MiB admission bound. Intake binds the snapshot when the
  archive digest, file count and inventory digest match. The report provenance has
  `kind: github_pr`, the URL, number, head and base commits.
- `src/veriflow/reports.py` — the HTML and Markdown report label `GitHub PR: {url} head {sha}`.
- `veriflow acquire-pr PR_URL OUTPUT --config pr-scan.json`.
- `tests/test_github_pr.py` — 68 tests with an in-process fake GitHub; one live test is skipped
  unless `VERIFLOW_PR_LIVE_CONFIG` and `VERIFLOW_PR_LIVE_URL` are set.

## What passed

- `uv run pytest`: 1840 passed, 87 skipped (PostgreSQL fleet tests and the live GitHub test).
- `uv run ruff check .` and `uv run ruff format --check .`.
- The token test scans every file in the output directory and the state directory, and checks
  that only requests to the API base carry the token.

## Non-claims

- The fake GitHub answers in the documented shape; it is not a recording of a real server.
  The live test has not run in this slice, on github.com or on Enterprise Server.
- The receipt does not authenticate GitHub's history or archive. The head commit alone is
  acquired; the base and the merge base are not.
- `file_list_complete: false` when GitHub lists fewer files than it counts (its limit is 3000).
- Omitted files are not scanned. P02 must show them as coverage gaps.

## Next step

P02 — PR scan orchestrator (CLI): acquire, import, plan the profiles from changed languages and
effective CWEs, scan, LLM discovery and triage, relevance labels, and the result JSON.
