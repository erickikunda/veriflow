# Fleet operations

Status: covers fleet slices F00–F03. The fleet has a database schema and its migration
lifecycle; it has no API, worker or UI yet. Local `veriflow` commands do not use any of this.

## Install

```bash
uv sync --locked --extra fleet
```

The `fleet` extra adds the PostgreSQL driver and the later service dependencies. Local CLI use
does not need it.

## Database roles

The fleet uses two PostgreSQL roles. Each has its own URL in its own environment variable; the
configuration file names the variables, never the URLs.

| Role | Configuration field | Can do | Cannot do |
|---|---|---|---|
| Migration role | `migration_database_url_env` | Create and change the `fleet` schema | — (use it only for migrations) |
| Runtime role | `database_url_env` | Read and write rows in `fleet` tables | Create, alter, drop or truncate tables; create schemas; change the schema version |

Example bootstrap, run once by a database administrator (names are examples):

```sql
CREATE ROLE veriflow_fleet_migrator LOGIN PASSWORD '...';
CREATE ROLE veriflow_fleet_app LOGIN PASSWORD '...';
CREATE DATABASE veriflow_fleet OWNER veriflow_fleet_migrator;
REVOKE ALL ON DATABASE veriflow_fleet FROM PUBLIC;
GRANT CONNECT ON DATABASE veriflow_fleet TO veriflow_fleet_app;
```

Use PostgreSQL 15 or later, where the `public` schema does not let other roles create objects.
Tests and CI use `postgres:17.6@sha256:00bc86618629af00d2937fdc5a5d63db3ff8450acf52f0636ec813c7f4902929`.

## Migrate

Run migrations once per release, before any new service replica starts:

```bash
export VERIFLOW_FLEET_MIGRATION_URL='postgresql://veriflow_fleet_migrator:...@db/veriflow_fleet'
uv run veriflow fleet migrate --config fleet.json --grant-runtime veriflow_fleet_app
```

- The command takes a transaction-scoped advisory lock, so two concurrent runs apply each
  migration once.
- `--grant-runtime` grants the runtime role usage of the `fleet` schema and row access to its
  tables and sequences, and read-only access to the version table. Run it after every
  migration that adds tables.
- The fleet history (`f0001`, `f0002`, …) and its version table `fleet.fleet_alembic_version`
  are separate from the local SQLite history (`0001`–`0012`).

## Startup check

```bash
export VERIFLOW_FLEET_DATABASE_URL='postgresql://veriflow_fleet_app:...@db/veriflow_fleet'
uv run veriflow fleet db-status --config fleet.json
```

Services make the same check at startup and refuse to start unless the schema is exactly at
their release's head. They never migrate, so replicas cannot race each other to change the
schema. Errors name the cause and an error type; they never print the URL or credentials.

Every connection gets a bounded pool and per-session deadlines from `database` in the
configuration: `statement_timeout`, `lock_timeout` and `idle_in_transaction_session_timeout`
(defaults 5 s, 2 s and 10 s), and a connect timeout.

## Queue settings

`queue` in the fleet configuration bounds the job queue (defaults in brackets): `lease_seconds`
[120], `backoff_base_seconds` [30], `backoff_max_seconds` [900], `max_active_per_tenant` [20],
`max_active_per_pool` [50], `aging_seconds` [60], `claim_candidates` [20], `reconcile_batch`
[100]. A worker must heartbeat well inside `lease_seconds`; a missed lease is closed by
reconciliation and the job retries after backoff, with a new attempt generation.

Dispatch can be set to `suspended` or `draining` for the whole fleet or one tenant. Both stop new
claims; running work continues until it finishes or its lease expires. Every change is versioned
and audited. The admin route arrives in F13; the service method exists now.

## Workers

```bash
veriflow fleet worker --config fleet.json --owner worker-1 --workspace /scratch \
  --backend container --image <registry>/veriflow@sha256:<digest> --resource-class standard
```

A worker claims one job at a time and runs it in `<workspace>/<attempt>`. That directory holds
the request, the verified inputs, a private SQLite state and the output; it is wiped after the
attempt. The worker renews its lease every third of `lease_seconds` on its own thread. When a
renewal is refused, or no renewal succeeds for almost a lease, it stops the runner and
publishes nothing. Another worker takes the job after reconciliation and backoff.

- `--backend local` runs the runner as a child process group on the worker host. It is for
  development and synthetic fixtures only, and the production profile refuses it.
- `--backend container` runs each attempt with `--network none`, a read-only root, no
  capabilities, `no-new-privileges`, the resource class's CPU and memory, and only the
  workspace mounted. The worker needs the container engine; the scanner container never gets
  the engine socket. A container attempt has not been run yet; qualify the image first.
- SIGTERM or SIGINT drains: no new claims, and the current attempt either finishes or, after
  300 s, is stopped and closed as `internal/worker_draining` so that it retries.
- `--retained-root DIR --retained-integration ID` serves development archives for `retained`
  sources. Git and GCS acquisition arrive with the F07 integrations.
- A killed worker leaves its scratch directory; delete stale `att-*` directories when the
  worker is not running.

The policy's `overall_deadline_seconds` bounds each attempt. Model use is refused until F09: a
policy with a model mode other than `off` fails with `input_rejected/model_use_not_available`.

## Artifact store

`artifact_backend` in the fleet configuration names one object store:

- `{"kind": "gcs", "bucket": "...", "prefix": "..."}` — production. The service account needs
  object create, get and list on the bucket, and delete only when orphan deletion is enabled.
  Every write is create-only (`if_generation_match=0`); every read names the object generation
  that was accepted.
- `{"kind": "filesystem", "directory": "...", "prefix": "..."}` — development and tests only;
  the production profile refuses it. Objects are read-only files published by a hard link.

Workers write only under their own attempt prefix:
`<prefix>/tenants/<tenant>/scans/<scan>/jobs/<job>/attempts/<attempt>/g<generation>/<path>`.
An upload is hashed while it streams and refused above its byte limit. A retry with the same
bytes returns the stored object; other bytes at the same key are refused. Publication re-reads
every manifest file, checks its length and SHA-256, and pins its version. The database then
records the artifacts, the result, its coverage and a result projection in one transaction. An
object-store ETag or CRC32C is never used as the SHA-256.

A source archive needs `artifact.source.read` as well as `fleet.read`; reports and logs need
`fleet.read`. Every download is an attachment with `nosniff`, a `sandbox` content security
policy and `no-store`, so report HTML never runs in the UI origin. A worker reads its input only
through a short-lived grant (at most 300 s and never past its lease) for an artifact that its
live claim names.

### Orphans and integrity

A stale worker's uploads, and uploads of attempts that failed, are never referenced. Report
them with the runtime role:

```bash
veriflow fleet artifacts-orphans --config fleet.json            # dry run, one page
veriflow fleet artifacts-orphans --config fleet.json --after KEY # next page
```

An object is an orphan only when its attempt is finished, nothing references it, and it is
older than `orphan_grace_seconds` (default 86,400; at least 3,600). Objects of unknown attempts
and unrecognized keys are reported and never deleted; after a database restore they can belong
to work that the restored database does not know. Deletion needs `"orphan_cleanup": "delete"`
in the configuration and `--apply`, and it names the exact object version.

`veriflow fleet artifacts-check --config fleet.json` lists accepted artifacts whose pinned
object is missing or replaced. It repairs nothing. Run it after a restore or a storage
incident; a replaced object is never served, because reads name the accepted version and the
stream checks the SHA-256 before the last chunk.

## Backup

- Use the platform's continuous backup (base backup plus WAL archiving, point-in-time
  recovery) for the fleet database. For a small or test deployment, `pg_dump --format=custom`
  of the whole database is a consistent snapshot.
- Back up the database and the artifact store together in time. A database restored to a point
  after an artifact deletion would reference missing bytes; `veriflow fleet artifacts-check`
  reports such references. F11 adds the restore procedure around it.
- Record the schema revision with each backup (`veriflow fleet db-status`).

## Rollback is forward repair

Fleet migrations have no downgrade: `downgrade()` raises, because dropping tables or columns
would lose job, audit and accounting history. To recover from a bad release:

1. Stop the services of the new release. The old release refuses to start against a newer
   schema; this is intended.
2. If the new schema is sound, deploy a fixed release for the same head, or a new forward
   migration that repairs the problem.
3. If the data is damaged, restore the last good backup to a new database, check its revision,
   migrate it forward with the migration role, and point the services at it.

Migrations are additive where possible, so that a release and the previous one can run against
the same schema during a rolling update. F13 defines the supported worker/API schema ranges.

## Local PostgreSQL for tests

```bash
docker compose -f deploy/fleet/compose.test.yml -p veriflow-fleet-test up -d --wait
export VERIFLOW_FLEET_TEST_DATABASE_URL=postgresql://veriflow_test_admin@127.0.0.1:55432/veriflow_test
uv run pytest tests/fleet -m postgres
docker compose -f deploy/fleet/compose.test.yml -p veriflow-fleet-test down
```

The test service listens on 127.0.0.1 only, uses trust authentication and keeps its data in
memory. Never use it for a deployment. Without `VERIFLOW_FLEET_TEST_DATABASE_URL` the
PostgreSQL tests skip; with `VERIFLOW_FLEET_REQUIRE_POSTGRES=1` (set in CI) they fail instead.

## Measurement

`scripts/measure_fleet.py` measures single-host pipeline runs over a benchmark manifest; see
[Fleet F00](../development/fleet-f00.md).
