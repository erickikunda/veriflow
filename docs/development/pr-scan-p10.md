# PR scan P10 — Container and operator guide

Plan: [PR scan implementation plan](../plans/pr-scan-implementation-plan.md), slice P10. Date:
27 November 2026. Baseline: `5c0a8a6` (P08). P09 (conditional improvements) is not started;
its items wait for measurements on real pull requests. Status: an image recipe and an
in-container acceptance exist for `veriflow serve`, and the operator guide is complete for one
host. **The image has not been built and the container suite has not run: the Docker daemon
was not running on this machine.**

## What was added

- `containers/Containerfile.pr-scan-api` — on `veriflow:joern-linux-poc` (pinned JDK and Joern
  4.0.625): installs `containers/requirements-api.lock` with `--require-hashes` and binary
  wheels only, then the current wheel (`pip check`); records the input digests; `/state` volume,
  `/config` mount, user `1001:0`, port 8080, a `HEALTHCHECK` on `/v1/health`; entrypoint
  `veriflow --state-dir /state`, command `serve --config /config/pr-scan.json --host 0.0.0.0
  --port 8080`.
- `containers/requirements-api.lock` — `uv export --frozen --extra api …` (38 packages with
  hashes, including FastAPI 0.162.0, uvicorn 0.54.0, Starlette 1.10.0, cryptography 50.0.1).
- `scripts/validate_pr_scan_api.py` — runs inside the container: a throw-away CA and server
  certificate; a fake GitHub Enterprise Server on `127.0.0.1:8443` over HTTPS (PR, files,
  tarball redirect to `/_codeload/` with a check that the token is not sent there, `/user`,
  comments list, create and edit); `veriflow init`, `api-token-create`, `veriflow serve` with
  real Joern and replay triage. For this acceptance only, a wrapper sends connections for
  `github.acceptance.test:443` to the fake server. Six cases: `ready`, `scan-with-comment`,
  `same-head-reused`, `unconfigured-host-refused`, `usage`, `loopback-only-network`.
- `scripts/validate_container.py` — suite `pr-scan-api`, 6 cases, under the existing restricted
  settings (`--network none`, `--read-only`, `--cap-drop ALL`, `no-new-privileges`, 2 CPUs,
  4 GiB, 256 PIDs).
- `docs/guides/pr-scan-api.md` — new sections: container image, network egress, production
  limits and sizing, operation (backup, upgrade, tokens, acceptance), known limits.
- `docs/guides/container-operator-guide.md` — the `pr-scan-api` suite.
- `tests/test_pr_scan_container.py` — 3 static tests: the recipe copies only files that
  exist, the lock pins the server stack with hashes, the image runs unprivileged with a state
  volume.

## What passed

- `uv run pytest`: 2006 passed, 87 skipped.
- `uv run ruff check .` and `uv run ruff format --check .`.
- `scripts/validate_pr_scan_api.py` **on the host** with Joern 4.0.625: `ready`,
  `scan-with-comment` (9.1 s), `same-head-reused`, `unconfigured-host-refused` and `usage`
  pass. `loopback-only-network` fails on the host, as expected, because the host has network
  interfaces; it must pass in the container.

## Not run

- `docker build` of `Containerfile.joern` and `Containerfile.pr-scan-api`, and
  `validate_container.py --suite pr-scan-api`: the Docker daemon was not running.

## Non-claims

- The fake GitHub server answers the documented routes; it is not GitHub Enterprise Server.
- A host run is not the restricted-container qualification.
- No deployment, TLS reverse proxy or egress policy was set up or tested; the guide describes
  them.

## Next step

Start Docker, build the two images and run the `pr-scan-api` and `joern-pr-scan` suites; then
measure real pull requests (P08 acceptance) to decide on P09.
