# VeriFlow PR scan as a GitHub Action: developer guide

The VeriFlow Action asks your organization's VeriFlow server to scan a pull request. The server
reads the pull request, scans the changed code for the configured CWEs, and posts **one**
comment on the pull request. Each new push updates that comment.

The comment lists **candidates**: places where the code may have a weakness. For each
triaged candidate it shows the model assessment (`needs_review`, `likely_false_positive` or
`abstain`), the model's explanation and a model-reported confidence. **All three are
unverified model output, and the confidence is not calibrated.** A candidate is a reason to
look, not a finding. Zero candidates does not mean that the change is safe.

## 1. What you need from your VeriFlow operator

- The API URL of the VeriFlow server, for example `https://veriflow.example.com`. Your runners
  must be able to reach it (section 6).
- OIDC enabled for your repository on the server (recommended), or an API token.
- PR comments enabled for your GitHub host.

The operator steps are in [the PR scan API guide](pr-scan-api.md), sections 6 and 7.

## 2. Add the workflow

1. Copy [`integrations/github-action/examples/veriflow-pr-scan.yml`](../../integrations/github-action/examples/veriflow-pr-scan.yml)
   to `.github/workflows/veriflow-pr-scan.yml` in your repository.
2. Replace `YOUR-ORG/traceproof` with the repository that holds the Action, and `@v1` with the
   tag your operator gives you.
3. Add a repository or organization variable `VERIFLOW_API_URL` with the API URL.
4. Change `cwes` to the extra CWEs you want; the server's default list always applies unless
   you set `cwe-mode: replace`.

The workflow needs these permissions:

```yaml
permissions:
  contents: read
  id-token: write   # lets the job ask GitHub for an OIDC token
```

The Action never checks out your code. Do not add `actions/checkout` for it.

## 3. When it runs

| You do | The Action |
|---|---|
| Open, reopen, push to, or mark ready a pull request | Scans the pull request. Drafts are skipped unless `include-drafts: true` |
| Run the workflow from the Actions tab (`workflow_dispatch`) with a PR number | Scans that pull request, with the CWEs and mode you enter |
| Comment `/veriflow scan` on a pull request | Scans it with the workflow's CWEs |
| Comment `/veriflow scan CWE-89 CWE-79` | Adds those CWEs to the defaults |
| Comment `/veriflow scan CWE-89 --replace` | Scans only CWE-89 |

Only comment authors with `author_association` `OWNER`, `MEMBER` or `COLLABORATOR` can start a
scan; change `allowed-associations` to change this. Other comments do nothing. The command must
be the start of the first line of the comment.

A new push cancels the older job of the same pull request (the `concurrency` block). On the
server, a scan that is still queued takes the new push into account when it starts; a scan that
is already running finishes, and a new scan follows. The comment always shows the latest scan.

## 4. Inputs and outputs

| Input | Default | Meaning |
|---|---|---|
| `api-url` | required | VeriFlow API base URL (HTTPS; plain HTTP only for localhost) |
| `api-token` | empty | A VeriFlow API token from a secret; empty means OIDC |
| `oidc-audience` | `veriflow` | The audience your server accepts |
| `cwes` | empty | Extra CWEs, separated by spaces |
| `cwe-mode` | `add` | `add` to the server defaults, or `replace` |
| `comment` | `true` | Ask the server to write or update its comment |
| `wait-minutes` | `20` | How long the job waits; the scan continues on the server after that |
| `fail-on` | `never` | `never`, `needs-review` or `scan-error` |
| `include-drafts` | `false` | Also scan draft pull requests |
| `command` | `/veriflow scan` | The comment command |
| `allowed-associations` | `OWNER,MEMBER,COLLABORATOR` | Who may use the command |

Outputs: `run-id`, `state`, `candidates`, `needs-review`, `comment-url`, `result-url`. The job
summary shows the same numbers.

`fail-on: needs-review` fails the job when at least one candidate passed the evidence gate and
the model assessed it as `needs_review`. Use it only as a "please look" signal: the assessment
is unverified, and the scan can miss weaknesses. The default, `never`, never fails the job
because of a candidate. `scan-error` fails the job when the scan fails or does not end in time.

## 5. Reading the comment

- **Header:** the scan state, the head commit, the CWEs scanned, the CWEs that VeriFlow cannot
  scan yet for your languages ("Unsupported"), and the run ID.
- **Table:** one row for each triaged candidate: CWE, a link to the line, where the candidate
  came from (`joern` is deterministic data-flow discovery, `llm_discovery` is model-proposed),
  relevance (`in_diff`: a flow step is on a changed line; `touches_diff`: a flow step is in a
  changed file), the model assessment, the model-reported confidence, and the gate result.
- `abstained (evidence gate)` means that the model's citations did not match the source, so
  VeriFlow does not show its text. Look at the location yourself.
- **Details:** the model's explanation and counterevidence. They are shown as plain text:
  mentions, links and HTML in them do nothing.
- **Footer:** candidates that were not triaged (outside the diff, outside the CWE set,
  duplicates), coverage gaps (files not scanned, unsupported CWEs, a stopped budget), and model
  use.

To scan again without a push, comment `/veriflow scan`.

## 6. Runners and network

- **GitHub-hosted runners** reach only internet endpoints. The VeriFlow API then needs a public
  HTTPS endpoint. OIDC means that no long-lived secret is stored in GitHub.
- **Self-hosted runners** (common on GitHub Enterprise Server) can use an internal endpoint.
  The Action needs `python3` 3.9 or later and `bash` on the runner; it installs nothing.
- GitHub Enterprise Server works the same way. The Action builds the pull request URL from
  `GITHUB_SERVER_URL`, and the server checks the OIDC token against your server's issuer.

## 7. Pull requests from forks

On `pull_request`, a job for a pull request from a fork gets no secrets and no OIDC token. For
forks, use [`veriflow-pr-scan-forks.yml`](../../integrations/github-action/examples/veriflow-pr-scan-forks.yml),
which uses `pull_request_target`.

**Warning: `pull_request_target` runs with your repository's permissions. It is safe here only
because no step checks out or runs the pull request's code. Never add `actions/checkout` of the
pull request head, or any step that runs its files, to that workflow.**

The `/veriflow scan` comment also works for forks, because `issue_comment` jobs run in your
repository.

## 8. Using an API token instead of OIDC

Store the token as a secret and pass it:

```yaml
      - uses: YOUR-ORG/traceproof/integrations/github-action@v1
        with:
          api-url: ${{ vars.VERIFLOW_API_URL }}
          api-token: ${{ secrets.VERIFLOW_API_TOKEN }}
```

The token's repository patterns and its comment permission apply. Remove `id-token: write`
when you do not use OIDC.

## 9. Troubleshooting

| Message | Cause |
|---|---|
| `No api-token and no OIDC` | The workflow lacks `permissions: id-token: write` |
| `HTTP 401 unauthenticated: … audience` | `oidc-audience` differs from the server's |
| `HTTP 401 … may not use OIDC on this server` | The operator has not enabled OIDC for this repository |
| `HTTP 403 comment_not_allowed` | Comments are off for the host or for your repository's principal |
| `HTTP 403 repository_not_allowed` | The API token may not scan this repository |
| `the scan is still running` | `wait-minutes` ended; the comment appears when the scan ends |
