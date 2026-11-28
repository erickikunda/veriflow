# Fleet F04 — Artifact transfer and authoritative publication

Plan: [distributed fleet implementation plan](../plans/distributed-fleet-implementation-plan.md),
slice F04. Date: 28 November 2026. Baseline: `0655903` (PR scan P10; fleet work last at
`22fac24`, F03). Status: attempt-scoped immutable object storage, bounded streaming upload,
SHA-256 verification and publication that commits artifacts, result, coverage and a projection in
one transaction. Tested against real PostgreSQL 17.6 and a filesystem store; the GCS adapter is
tested against a fake client only. **No authorized test bucket was available, so the live GCS
test did not run.** No HTTP route or worker loop exists yet; F05 adds the worker, F06 the routes.

## What was added

- `src/veriflow/fleet/artifacts.py`:
  - `FilesystemStore` (development and tests): read-only files, written to a temporary file and
    published by a hard link, so a key is created once; links in a key are refused; the version
    is inode plus modification time.
  - `GcsStore`: create-only writes (`if_generation_match=0`), reads pinned to the accepted
    generation with bounded range reads, version-pinned deletes. ETag and CRC32C are not used
    as SHA-256.
  - `attempt_key` — `<prefix>/tenants/<t>/scans/<s>/jobs/<j>/attempts/<a>/g<generation>/<path>`,
    built from the claim; `parse_key` reads it back.
  - `stage` — hashes while it streams, refuses above the byte limit, returns the stored object
    for an identical retry and refuses other bytes at the same key.
  - `verify` — re-reads the object and checks length and SHA-256.
  - `verified_chunks` — streams a pinned version and holds back the last chunk until the bytes
    match.
  - `decode_manifest` (1 MiB limit), `can_read`, `serving_headers` and `download_name`.
  - `AttemptTransfer` — the worker side of `ArtifactTransfer`.
- `src/veriflow/fleet/publication.py`:
  - `Publisher.publish` — checks the manifest IDs against the attempt, makes a read-only lease
    check (`QueueService.may_publish`) so a stale worker causes no object reads, verifies every
    file outside a transaction, then calls `QueueService.complete`.
  - `ArtifactAccess` — `grant` and `grant_content` for worker inputs; `download` for users.
  - `orphan_report` and `accepted_report`.
- `QueueService.complete(authority, manifest, artifacts)` now requires one verified object for
  each manifest file. It recomputes each key from the locked scan, job and attempt rows and
  compares key, SHA-256 and length; worker-supplied keys are never trusted. In the same
  transaction it writes the `artifacts` rows and a `result_projections` row (coverage counts by
  outcome, file counts by access, total bytes). The acquisition's scan input now names the real
  artifact IDs instead of the F03 provisional ones; the ID rule is the same.
- Migration `f0004`: `artifacts` (unique per result and path, unique object key, tenant-scoped
  foreign keys to result, scan and attempt), `result_projections`, `input_grants`.
- `ArtifactBackend`: `directory` (exactly for `filesystem`), `orphan_cleanup` (`report_only`
  by default, or `delete`), `orphan_grace_seconds` (default 86,400, range 3,600 to 30 days); a
  prefix with `.` or `..` is refused. `examples/fleet-config.json` has a directory.
- `ArtifactTransfer` in `interfaces.py` now takes an `AttemptScope` (tenant, scan and authority)
  and `open` takes the expected SHA-256 and length.
- CLI: `veriflow fleet artifacts-orphans --config PATH [--limit N] [--after KEY] [--apply]` and
  `veriflow fleet artifacts-check --config PATH [--limit N] [--after ID]`.
- `docs/guides/fleet-operations.md` — artifact store, access, downloads, orphans and integrity.

## Rules

**Write.** A worker writes only under its own attempt prefix. Paths follow the manifest rule
(plain relative names with `[A-Za-z0-9._/-]`, no empty, `.` or `..` part, at most 255
characters). Keys are at most 512 characters.

**Publish.** Objects are read and checked outside any database transaction. Each verified
version is pinned. Inside the transaction, `complete` checks the lease, the assignment and the
objects, then writes everything together. When an object is replaced after verification, the
store creates a new version. Reads name the accepted version, so they fail as missing and do not
serve the new bytes.

**Retry.** A crash after upload and before commit: the worker uploads again (the same bytes are
accepted) and publishes; there is one result. A crash after commit and before the response: the
retry gets `already_accepted` with the same result ID, also after the lease time has passed. Two
identical concurrent publications serialize on the scan row; one is accepted and the other gets
`already_accepted`.

**Read.** A worker gets a grant only for the archive or receipt that its live claim names, and
only while its lease is live. The grant expires after at most 300 s and never after the lease.
Another tenant's artifact, and a missing one, give `not_found`. User downloads are scoped to the
tenant. A source archive also needs `artifact.source.read`, so `fleet.read` alone gets
`forbidden`. Every download is an attachment (`<scan>-<base name>` with unsafe characters
replaced), with `nosniff`, `sandbox; default-src 'none'`, `same-origin` resource policy,
`private, no-store` and `no-referrer`.

**Orphans.** An object is an orphan only when it is unreferenced, its attempt is finished, and
it is older than the grace period counted from the later of the finish time and the object
time. A finished attempt cannot publish again, because its result rows and its finish time
commit together. The report reads the attempts first and the references second, so it sees
both or neither. Objects of an unknown attempt, or with a key that does not parse, are
reported and never deleted. A deletion names the exact version.

## Commands and results

With the local test service and `VERIFLOW_FLEET_REQUIRE_POSTGRES=1`:

- `uv run pytest tests/fleet` → 145 passed, 1 skipped (the live GCS test), 13.4 s.
- `uv run pytest tests/fleet/test_publication.py`, 5 times in a row → 14 passed each time.
- `uv run pytest` → 2156 passed, 2 skipped (the two live tests). Without PostgreSQL: 2056 passed,
  102 skipped.
- `uv run ruff check .`, `uv run ruff format --check .`, `uv lock --check` → pass.

New tests:

- `tests/fleet/test_artifacts.py` — 45 tests, no database. Each store test runs on the
  filesystem store and on the fake GCS client. They cover:
  - key scope and parsing, and 10 traversal and unsafe paths
  - hashing while writing, the size limit with no object left behind, and an identical retry
  - other bytes at the same key, and create-only writes
  - truncated, corrupt, missing and replaced objects, and the held-back last chunk
  - paged listing and version-pinned delete
  - transfer scope, links in a key and read-only files
  - an oversized or invalid manifest, the access matrix and the download headers
- `tests/fleet/test_publication.py` — 14 tests on real PostgreSQL:
  - registration of the scan input and its projection, and the coverage projection
  - truncated, corrupt and missing uploads publish nothing
  - a crash after upload, a lost response after commit, and concurrent identical publications
    (5 rounds)
  - a stale worker's upload stays unreferenced; it is within grace, then an orphan, refused for
    deletion while disabled, then deleted; the accepted objects are untouched
  - live, unknown and unrecognized objects are never deleted
  - forged object keys and missing objects are refused
  - input grants: the named input only, no other tenant, refused after expiry or lost lease
  - tenant-scoped downloads and source access
  - a replaced accepted object is detected and not served
- `tests/fleet/test_gcs_live.py` — 1 test that runs only with `VERIFLOW_FLEET_GCS_TEST_BUCKET`
  and Application Default Credentials. Skipped here.
- `tests/test_fleet_contracts.py` — 5 more rejected artifact-backend settings.
- `tests/fleet/test_queue.py` — the F03 tests now publish with verified objects.

## Review findings

- **Fixed in the slice:** the first stale-worker test reclaimed before the backoff ended; the
  concurrent test claimed the dependent scan job in its second round. Both were test errors.
- **Design change:** `ArtifactTransfer.put` takes an `AttemptScope` instead of an `Authority`,
  because the key needs the tenant and scan IDs. Those come from the claim, not from the
  worker's request.
- Open: the filesystem version is inode plus modification time. A same-size in-place rewrite
  inside one timestamp tick would keep the version; the SHA-256 check on every read still
  refuses it. The filesystem store is development-only.
- Open: verification re-reads every byte (up to the 1 GiB manifest limit). It is correct but
  costs one extra read per object. No measurement yet.
- Open: `grant_content` and `download` return a stream; the HTTP routes that serve them, with
  their rate limits, arrive in F06. Signed URL grants are not implemented; the schema allows
  them later.
- Not done: the live GCS adapter test (no authorized bucket), and log chunk upload (F05).

## Non-claims

- The GCS adapter was not run against Google Cloud Storage. The fake client models generation
  preconditions; it is not the service.
- No HTTP route serves artifacts yet, so the download headers are tested as values, not in a
  browser.
- Concurrency evidence comes from one PostgreSQL instance on one host.

## Next step

F05 — private repository runner and local fleet loop. Before cloud qualification, run
`tests/fleet/test_gcs_live.py` against an authorized test bucket.
