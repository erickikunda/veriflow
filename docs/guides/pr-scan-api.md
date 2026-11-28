# PR scan API: operator guide

This guide covers the configuration, API tokens, `veriflow serve`, the routes, PR comments,
GitHub Actions OIDC, the container image and production operation. The API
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

## 8. Container image

The image adds the hash-locked `api` extra and the current wheel to the qualified Joern base.

```sh
uv build
docker build -f containers/Containerfile.joern -t veriflow:joern-linux-poc .
docker build --network=none -f containers/Containerfile.pr-scan-api -t veriflow:pr-scan-api .
```

After a dependency change, refresh the lock with
`uv export --frozen --extra api --no-dev --no-emit-project --format requirements-txt
--output-file containers/requirements-api.lock`.

Run it with a state volume, a read-only configuration and secrets as files:

```sh
docker run -d --name veriflow-pr-scan \
  --user 1001:0 --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --memory 8g --cpus 4 --pids-limit 512 \
  --tmpfs /tmp:rw,exec,nosuid,nodev,size=2g \
  -v veriflow-state:/state \
  -v /etc/veriflow:/config:ro \
  -v /run/secrets/veriflow:/run/secrets/veriflow:ro \
  -p 127.0.0.1:8080:8080 \
  veriflow:pr-scan-api
```

- `/config/pr-scan.json` names `token_file: /run/secrets/veriflow/<host>-pat` for each host
  and the model configs under `/config`. The model API key comes from the environment variable
  that the model config names (`--env-file` or your orchestrator's secret injection).
- The entrypoint is `veriflow --state-dir /state`; the default command is
  `serve --config /config/pr-scan.json --host 0.0.0.0 --port 8080`. The server migrates the
  schema at start.
- The image has a `HEALTHCHECK` on `/v1/health`. Use `/v1/ready` for readiness: it answers
  `503` while the worker is down or a host's PAT is missing.

## 9. Network

The container needs outbound HTTPS to:

- each configured host's API base and archive hosts (section 2), and
- each model endpoint in the model configs.

Allow nothing else. Joern runs inside the same container and needs no network; the container
acceptance runs with `--network=none`. Set a host's `proxy` (and `ca_bundle` for an inspecting
proxy) when egress goes through a proxy; environment proxy variables are ignored. Put a TLS
reverse proxy in front of port 8080, bound the request body there (the API refuses a declared
body over 64 KiB, but not a chunked one), and give GitHub-hosted runners only that endpoint.

## 10. Production limits and sizing

| Setting | Default | Notes |
|---|---|---|
| `service.budget_micro_usd` | required | Per scan; triage and discovery share it |
| `service.max_requests` | 200 | Model calls per scan; verdict-cache hits do not count |
| `service.max_queue_depth` | 100 | `503 queue_full` above it |
| `service.max_wait_seconds` | 60 | Upper bound for `wait_seconds` |
| `service.triage_concurrency` | 4 | Provider calls in flight per scan |
| `service.joern_heap_mb` | 2048 | Per Joern JVM; the JVMs of a scan run one at a time |
| `service.query_timeout_seconds` | 600 | Per profile; a batch gets profiles × this, at most 3600 |
| `limits.max_changed_files` | 3000 | GitHub lists at most 3000 |
| `limits.max_archive_bytes` | 256 MiB | Head tarball |
| `limits.max_source_bytes` | 512 MiB | Admitted source after omissions |
| Token `rate_limit_per_minute` | 60 | In process memory; a restart resets it |

One worker runs one scan at a time. Give the container memory for the Joern heap plus about
2 GiB, and plan disk for snapshots, CPGs and scan output in `/state`; nothing is deleted
automatically yet.

## 11. Operation

- **Backup:** stop the container, then copy the `/state` volume. The database is SQLite in WAL
  mode; copy `veriflow.db`, `veriflow.db-wal` and the rest of the directory together.
- **Upgrade:** build the new image and start it on the same volume; migrations run at start.
  Scans left `running` resume in place.
- **Tokens:** `docker exec veriflow-pr-scan veriflow --state-dir /state api-token-create …`,
  `api-token-list` and `api-token-disable`. Disabling an `oidc …` principal blocks that
  repository's workflows.
- **Acceptance:** `uv run python scripts/validate_container.py work/pr-scan-api-acceptance
  --suite pr-scan-api --image veriflow:pr-scan-api` (see the container operator guide).

## 12. Known limits

- `/v1/ready` checks that each PAT is present and well formed; it does not ask GitHub.
- A request body without `Content-Length` (chunked) is not bounded by the API; bound it at the
  reverse proxy.
- One worker; the scan scope is the full head snapshot of the changed languages (no diff
  closure yet).
- The rate limit and the OIDC key cache live in process memory.
- No automatic clean-up of `/state`.
