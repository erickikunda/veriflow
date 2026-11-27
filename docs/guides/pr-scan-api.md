# PR scan API: operator guide (P08 baseline)

This guide covers what exists after slice P03: the configuration, API tokens, `veriflow serve`
and the routes. P10 completes it with the container image and the production limits. The API
returns **candidates and unverified model output, never a security verdict**. Zero candidates
does not mean that the change is safe.

## 1. Install

```sh
uv sync --locked --extra api
veriflow --state-dir /srv/veriflow init
```

## 2. Configure

Write one PR-scan configuration file. It names hosts and token **references**; it never holds
a token. A field called `token` is refused.

```json
{
  "schema_version": "1",
  "default_cwes": ["CWE-22", "CWE-78", "CWE-89", "CWE-918"],
  "hosts": [
    {"web_host": "github.com", "token_env": "VERIFLOW_GITHUB_COM_PAT",
     "classification": "internal"},
    {"web_host": "github.example.com", "token_file": "/run/secrets/ghe-pat",
     "ca_bundle": "/etc/pki/corp-ca.pem", "classification": "internal"}
  ],
  "service": {
    "advisory_config": "/srv/veriflow/models/triage.json",
    "discovery_config": "/srv/veriflow/models/discovery.json",
    "joern_home": "/opt/joern-cli",
    "budget_micro_usd": 500000,
    "max_requests": 200
  }
}
```

- Each host's PAT needs read access to the repositories (`Contents: read`, `Metadata: read`,
  `Pull requests: read` for a fine-grained PAT).
- The host `classification` must be in `allowed_classifications` of each model config, and
  live model configs need `allow_source_transmission: true`.
- Every API scan is metered: `budget_micro_usd` and `max_requests` apply to each scan.
- Omit `discovery_config` to turn LLM discovery off. Discovery sends only the changed hunks
  (with 8 lines of context) for the CWEs that LLM discovery accepts, and makes **no call** when
  no hunk contains a marker of a target CWE. That skip is a coverage gap in the result
  (`llm_discovery_not_completed`, `skipped_no_marker`), not a negative finding. Set
  `"discovery_skip_without_marker": false` in `service` to always call the model.
- The verdict cache (`"verdict_cache": true`, the default) reuses a stored model decision when
  the evidence bundle, model config, prompt, gate and review policy are the same, for example an
  unchanged flow in a new push, or the same code in another repository on this server. The
  evidence gate runs on the reused decision again, and a hit costs nothing. The result marks it
  `triage.source: cache` with `cached_from`.
- Prompt caching is opt-in in a model config: `"prompt_cache": true` with
  `cache_read_micro_usd_per_1k` (OpenAI and Anthropic) and `cache_write_micro_usd_per_1k`
  (Anthropic). It puts the static requirements before the bundle and, for Anthropic, marks
  cache breakpoints. Cache tokens that a provider reports without a configured price keep the
  full reservation. `GET /v1/usage?from=YYYY-MM-DD&to=YYYY-MM-DD` shows a token's calls, cache
  hits, tokens and recorded charges by day.
- `"batch_profiles": true` (the default) runs the second and later profiles of a language in
  one Joern JVM against the shared CPG. Each profile still has its own attempt and report, and
  any batch problem falls back to separate runs. The result's `timing` gives seconds by stage.

## 3. Create API tokens

**Warning: the PAT can read every repository it has access to. A token's repository patterns
are the only limit on what its holder can read through result excerpts.** Grant the smallest
patterns that work.

```sh
veriflow --state-dir /srv/veriflow api-token-create ci-octo --repo 'github.com/octo/*'
veriflow --state-dir /srv/veriflow api-token-list
veriflow --state-dir /srv/veriflow api-token-disable TOKEN_ID
```

The token (`vfpr_…`) is printed once. The database keeps only its SHA-256. Patterns are
lowercase `host/owner/repo`; `owner` and `repo` may be `*`.

## 4. Serve

```sh
export VERIFLOW_GITHUB_COM_PAT=...
veriflow --state-dir /srv/veriflow serve --config /srv/veriflow/pr-scan.json \
  --host 127.0.0.1 --port 8080
```

One worker thread runs one scan at a time. Put a TLS reverse proxy in front, or give
`--ssl-certfile` and `--ssl-keyfile`. At startup, scans left `running` go back to the queue and
resume in their own directory under `<state-dir>/pr-scans/<run_id>`, with no second model
charge.

## 5. Use

```sh
curl -sS -X POST http://127.0.0.1:8080/v1/pr-scans \
  -H "Authorization: Bearer $VERIFLOW_TOKEN" -H "Idempotency-Key: ci-1234" \
  -H "Content-Type: application/json" \
  -d '{"pr_url": "https://github.com/octo/app/pull/7", "cwes": ["CWE-79"], "wait_seconds": 0}'
```

`POST` makes no network call and answers `202` with `run_id`. With `wait_seconds` (up to 60),
it answers `200` with the result if the scan ends in time. Then:

| Route | Use |
|---|---|
| `GET /v1/pr-scans/{run_id}` | State, attempts, last step |
| `GET /v1/pr-scans/{run_id}/result` | The result JSON; `409` until the scan ends |
| `GET /v1/pr-scans/{run_id}/events?after=N` | Ordered events with a cursor |
| `GET /v1/pr-scans/{run_id}/candidates/{candidate_id}` | Evidence bundle and triage history |
| `GET /v1/pr-scans/{run_id}/reports[/{report_id}?format=…]` | Immutable profile reports |
| `POST /v1/pr-scans/{run_id}/cancel`, `/rescan` | Stop a scan, or scan the PR again |
| `POST /v1/pr-scans/preview` | Plan only: SHAs, languages, profiles, CWE support |
| `GET /v1/pr-scans?repository=&number=&head_sha=&state=&cursor=` | History |
| `GET /v1/cwes`, `/v1/config`, `/v1/health`, `/v1/ready` | Catalog, defaults, probes |

A second request for a scan that is still queued or running gets the same `run_id`
(`deduplicated: true`). A later scan of the same head commit with the same inputs reuses the
finished result (`reused_from`) with no archive download and no model call.

## 6. PR comments

A scan can post **one** comment on its pull request, and later scans edit it.

1. Give the host's PAT write access to pull request comments. For a fine-grained PAT:
   `Contents: read`, `Metadata: read`, `Pull requests: read and write`. **Warning: a classic
   PAT needs `repo`, which also allows push; use a fine-grained PAT.**
2. Set `"comments_enabled": true` on the host in the configuration.
3. Create the token with `--may-comment`.
4. Send `"comment": true` with `POST /v1/pr-scans`.

The server writes the comment, not the caller. It finds its comment by a hidden marker and by
the PAT user as author, so a retry never makes a second comment. A scan never replaces the
comment of a scan created later for the same pull request (`skipped_newer_run`). A failed
comment does not change the result; see `comment_state` on the run,
`GET /v1/pr-scans/{run_id}/comment`, and retry with `POST /v1/pr-scans/{run_id}/comment`.
`GET /v1/pr-scans/{run_id}/summary` downloads the same Markdown.

The comment shows, for each triaged candidate: the CWE, a link to the head commit line, the
origin, the relevance, the model assessment and the model-reported confidence (both
unverified, the confidence not calibrated), and the gate result. When the evidence gate rejects
the model's citations, the row says `abstained (evidence gate)` and the model text is left out.
Model and repository text is made inert: HTML and Markdown are escaped, and mentions, issue
references, URLs and commit-like hex become code spans. The comment holds no source text.

## 7. GitHub Actions OIDC

A workflow can authenticate with its GitHub OIDC token in place of an API token. The server
checks the RS256 signature against the host issuer's published keys, the issuer, the audience,
`exp`, `iat` and `nbf` (60 s leeway), and the `repository` claim. The principal may scan **only
the repository named in the token**, and only if that repository matches one of `repositories`.

```json
{"web_host": "github.com", "token_env": "VERIFLOW_GITHUB_COM_PAT", "classification": "internal",
 "comments_enabled": true,
 "oidc": {"repositories": ["github.com/octo/*"], "audience": "veriflow", "may_comment": true}}
```

- Issuers: `https://token.actions.githubusercontent.com` (github.com),
  `https://{host}/_services/token` (Enterprise Server), `https://token.actions.{sub}.ghe.com`
  (Enterprise Cloud). Set `oidc.issuer` to override.
- The key location must be on the issuer's host. Keys are cached for 10 minutes; an unknown key
  ID refetches at most once a minute.
- Each repository becomes a principal named `oidc host/owner/repo` in `api-token-list`.
  `api-token-disable` on it blocks that repository's workflows.
- Developers follow [the GitHub Action guide](pr-scan-github-action.md).

## 8. What this does not do yet
- No diff-closure scope, verdict cache or prompt caching (P06–P08).
- `/v1/ready` checks that each PAT is present and well formed; it does not ask GitHub.
- A request body without `Content-Length` (chunked) is not bounded by the API; bound it at the
  reverse proxy.
