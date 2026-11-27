# PR scan P05 — GitHub Action, OIDC and developer guide

Plan: [PR scan implementation plan](../plans/pr-scan-implementation-plan.md), slice P05. Date:
27 November 2026. Baseline: `abedc0a` (P04). Status: a repository can add one workflow that
starts a VeriFlow scan on pull request events or on demand; the server checks the workflow's
GitHub OIDC token and posts the comment. **The Action has not run on GitHub yet.** P06–P08
reduce cost and latency.

## What was added

- `integrations/github-action/action.yml` — a composite action: inputs `api-url`,
  `api-token` (empty means OIDC), `oidc-audience` (`veriflow`), `cwes`, `cwe-mode` (`add`),
  `comment` (`true`), `wait-minutes` (20), `fail-on` (`never`), `include-drafts` (`false`),
  `command` (`/veriflow scan`), `allowed-associations` (`OWNER,MEMBER,COLLABORATOR`); outputs
  `run-id`, `state`, `candidates`, `needs-review`, `comment-url`, `result-url`.
- `integrations/github-action/veriflow_action.py` — standard library only, Python 3.9+:
  - events: `pull_request` and `pull_request_target` (drafts skipped by default),
    `workflow_dispatch` (`pr_number`, `cwes`, `cwe_mode`), `issue_comment` with the command at
    the start of the first line, `--replace`, CWE words only, and an author association check;
    other events and non-PR comments end with a notice and exit 0;
  - the PR URL comes from `GITHUB_SERVER_URL`, so Enterprise Server works;
  - the bearer is the API token or an OIDC token for the audience, masked with `::add-mask::`;
  - `POST` with `Idempotency-Key: gha:{run_id}:{attempt}:{number}` and audit-only `trigger`
    fields; up to 5 tries for 429 and 5xx, with `Retry-After`;
  - polling from 5 s, doubling to 30 s, until final or `wait-minutes`; the job summary; outputs;
  - exit codes: `never` → 0 except a configuration or submission error; `needs-review` → 1 for
    a gate-passed `needs_review` candidate or a failed scan; `scan-error` → 1 for a failed scan
    or a timeout.
- `integrations/github-action/examples/` — `veriflow-pr-scan.yml` (three triggers, OIDC,
  `concurrency` by PR) and `veriflow-pr-scan-forks.yml` (`pull_request_target`, with the
  warning). Neither checks out code.
- `src/veriflow/pr_scan_oidc.py` — RS256 verification with `cryptography`: header `alg` and
  `kid`; issuer must be a configured host's; signature before any claim is trusted; audience;
  `exp`, `iat`, `nbf` with 60 s leeway; `repository` claim matched against the host's
  `oidc.repositories`. Keys come from the issuer's discovery document; `jwks_uri` must be on the
  issuer's host. Keys are cached 10 minutes; an unknown `kid` refetches at most once a minute.
- `src/veriflow/pr_scan_config.py` — `Host.oidc` (`repositories`, `audience`, `issuer`,
  `may_comment`, `rate_limit_per_minute`) and `Host.oidc_issuer` (github.com,
  `https://{host}/_services/token`, `https://token.actions.{sub}.ghe.com`). `check_patterns`
  moved here from the service.
- `src/veriflow/pr_scan_service.py` — a JWT bearer goes to OIDC when a host enables it. Each
  repository becomes a stored principal (`oidc host/owner/repo`, UUID5 ID, patterns = that
  repository only), so rate limits and `api-token-disable` apply. The optional `trigger` field
  (source, event, actor, workflow run URL) is stored and never used for authorization or
  dedup. **In-flight dedup now merges only into a queued run**: a queued run reads the newest
  head when it starts, while a running run may be scanning an older head, so a new push then
  gets a new run.
- `pyproject.toml` — `cryptography` in the `api` extra (already locked through `fleet`).
- `docs/guides/pr-scan-github-action.md` (developer guide) and an OIDC section in
  `docs/guides/pr-scan-api.md`.
- Tests: `tests/test_pr_scan_oidc.py` (23) and `tests/test_github_action.py` (34), including
  the script under `/usr/bin/python3` 3.9.6 against a live local API, worker and fake GitHub,
  which posts the comment.

## What passed

- `uv run pytest`: 1967 passed, 87 skipped.
- `uv run ruff check .` and `uv run ruff format --check .`.

## Non-claims

- No run on github.com or Enterprise Server: GitHub's real OIDC tokens, issuers and the
  Actions runtime have not been exercised. The tests use a local RSA key and a fake issuer.
- `fail-on: needs-review` is a review signal on unverified model output, not a verdict.
- The examples name `YOUR-ORG/traceproof/integrations/github-action@v1`; no tag is published.
- The comment command's author check uses GitHub's `author_association`; it does not check
  team membership.

## Next step

P06 — diff-scoped LLM discovery.
