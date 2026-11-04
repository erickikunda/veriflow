# Fleet F02 — PostgreSQL persistence and migration lifecycle

Plan: [distributed fleet implementation plan](../plans/distributed-fleet-implementation-plan.md),
slice F02. Date: 4 November 2026. Baseline: `4633f96` (F01). Status: schema, migrations, roles
and startup check delivered and tested against real PostgreSQL 17.6. **No queue logic, service
method, API or worker exists yet**; F03 adds the transitions that use these tables.

## What was added

- `src/veriflow/fleet/persistence.py` — fleet-only SQLAlchemy metadata (schema `fleet`),
  bounded engine, `migrate`, `check_schema`, `grant_runtime`, `database_url`, and `safe`, which
  turns database errors into `VeriFlowError` with an error type only (no URL, SQL or values).
- `src/veriflow/fleet/migrations/` — a separate Alembic history: `f0001_core`, `f0002_operator`.
  Version table `fleet.fleet_alembic_version`. The local SQLite history `0001`–`0012` is
  unchanged.
- `src/veriflow/fleet/cli.py` — `veriflow fleet migrate --config PATH [--grant-runtime ROLE]`
  and `veriflow fleet db-status --config PATH`. Local commands and defaults are unchanged.
- `FleetConfig` gains `migration_database_url_env` (must differ from `database_url_env`) and
  bounded `database` settings: pool size 1–50 (default 5), overflow 0–50 (5), pool timeout
  1–60 s (10), connect timeout 1–60 s (5), statement timeout 100–60,000 ms (5,000), lock timeout
  10–60,000 ms (2,000), idle-in-transaction timeout 100–600,000 ms (10,000).
- `deploy/fleet/compose.test.yml` — pinned local test PostgreSQL
  (`postgres:17.6@sha256:00bc8661…2929`, 127.0.0.1 only, in-memory data, trust auth).
- `.github/workflows/fleet.yml` — CI with the same pinned service,
  `VERIFLOW_FLEET_REQUIRE_POSTGRES=1`, `uv sync --locked --extra fleet`, lint,
  `pytest tests/fleet -m postgres`, then the full suite.
- `pyproject.toml` — the `postgres` marker; an E501 exception for generated migration files.
- `docs/guides/fleet-operations.md` — roles, migration, startup check, backup and forward repair.
- Tests: `tests/fleet/test_persistence.py` (47, real PostgreSQL) and
  `tests/test_fleet_schema_static.py` (10, no database).

## Schema

`f0001_core` (16 tables): `tenants`, `policies`, `policy_drafts`, `policy_versions`,
`submissions`, `submission_items`, `scans`, `jobs`, `attempts`, `results`, `coverage`, `events`,
`progress_snapshots`, `log_chunks`, `model_operations`, `provider_attempts`.
`f0002_operator` (4 tables): `previews`, `browser_sessions`, `mutation_receipts`,
`configuration_audits`. Schedules and budgets come with their slices (F07, F08).

Rules carried by the database, not only by code:

- **Tenant scope.** Every tenant table has a non-null `tenant_id`. References are composite
  `(tenant_id, id)` foreign keys, so a row cannot point at another tenant's submission, scan,
  job, attempt, result, policy version or operation.
- **Idempotency and uniqueness.** Submissions are unique per `(tenant, principal,
  idempotency_key)`; mutation receipts per `(tenant, principal, operation, key)`; jobs per
  `(scan, logical_key, execution_epoch)`; attempts per `(job, attempt_number)` and
  `(job, generation)`; one accepted result per `(job, execution_epoch)`; one published policy
  version per `(draft, revision)`; event sequences per aggregate; model operation keys per
  `(tenant, scan)`.
- **Result provenance.** A result's `(job, attempt, epoch)` must name an attempt of that job in
  that epoch.
- **Checks.** Job state and stage values; `blocked_reason` exactly when blocked; priority 0–100;
  retry limit 0–10; non-negative counts and money; coverage outcomes; progress
  `completed ≤ total`; log chunks of 1–200 entries and at most 256 KiB; preview, receipt and
  session expiry order; audit scope (`tenant` ⇔ tenant ID); retirement fields set together.
- **Types.** Every timestamp is `timestamp with time zone`, defaulting to database `now()`.
  Money is `bigint` micro-USD. Documents are JSONB. Browser sessions store only a SHA-256 of
  the opaque session ID.
- **Indexes.** Claimable jobs (partial, `queued`/`retry_wait`, by resource class, priority and
  eligibility time); live leases (partial, unfinished attempts, by expiry); tenant status for
  scans and jobs; event cursors per tenant and per aggregate; preview and session expiry.
- Scans keep the frozen `effective_policy`, not only a pointer to a draft.

The migrations were rendered from this metadata by an Alembic diff against real PostgreSQL. A
test compares the migrated database with the metadata and requires no difference.

## Lifecycle

- `migrate` runs with the migration role inside one transaction that first takes
  `pg_advisory_xact_lock`; concurrent runs serialize, and each migration applies once.
- `grant_runtime` gives the runtime role schema usage, row access to tables and sequences, and
  `SELECT` only on the version table. The role name must be a plain identifier.
- `check_schema` refuses to start when the schema is missing, behind or unknown, and never
  migrates.
- `downgrade()` raises: rollback is forward repair or restore (see the operations guide).

## Commands and results

With the local test service up and `VERIFLOW_FLEET_TEST_DATABASE_URL` set:

- `uv run pytest tests/fleet -m postgres` → 47 passed (5.2 s).
- `VERIFLOW_FLEET_REQUIRE_POSTGRES=1 uv run pytest` → 1790 passed, 1 warning (96.2 s).
- Without the variables: `uv run pytest` → 1743 passed, 47 skipped, 1 warning (89.8 s).
- `VERIFLOW_FLEET_REQUIRE_POSTGRES=1` without a database URL → the 47 tests error; the run fails.
- `uv run ruff check .`, `uv run ruff format --check .`, `uv lock --check` → pass.

PostgreSQL tests cover: fresh install to head; refusal when unmigrated, behind or unknown, with
the revision left unchanged; upgrade `f0001 → f0002` and a pool restart with data preserved;
migration/metadata equality; two concurrent migrations; refused downgrade; seven DDL statements
refused for the runtime role, which can still write rows and cannot migrate; idempotency keys,
including two independent connections racing on one key (one row, one conflict); six
cross-tenant references; result uniqueness and provenance; coverage scope and values; job
uniqueness and seven state rules; one version per draft revision; event sequences; four bounded
values; operation keys; zoned timestamps and integer money; statement and lock deadlines with
errors that hide the URL and role; the pool bound; pool exhaustion as a controlled error, with
recovery once the connection returns; and the CLI with separate migration and
runtime URLs.

## Review findings

- **Fixed after owner review (P2):** `safe` read `exc.orig` from every `SQLAlchemyError`, but
  pool and engine errors (`TimeoutError`, `NoSuchModuleError`, `ArgumentError`) have no `orig`.
  With an exhausted pool, `check_schema` raised `AttributeError` instead of `VeriFlowError`.
  `safe` now uses `getattr(exc, "orig", None) or exc`. Tests: a real one-connection pool held
  open makes `check_schema` raise `Fleet database is unavailable (TimeoutError)` without the role
  name, and the pool works again after the connection returns; three SQLAlchemy errors without
  `orig` give a controlled message that does not repeat their text.

- **Fixed:** the first draft had no primary key on `browser_sessions` and only a unique
  constraint on `policy_versions`; both now have primary keys.
- **Fixed:** `tests/fleet/conftest.py` shadowed the root `conftest` module, which many tests
  import by name (72 collection errors). `tests/fleet` is now a package.
- **Fixed:** the metadata comparison first reported the Alembic version table; the comparison
  now ignores only that table.
- Open: `grant_runtime` must be run again after each migration that adds tables; default
  privileges are not set, so the migration role's future tables are not exposed by accident.
- Open: the local and CI services use trust authentication. Password or certificate
  authentication for real deployments is an F06/F12 configuration item.
- Not tested here: backup and restore. The guide records the procedure; F11 qualifies restore.

## Non-claims

- No transition logic, lease handling, claim query or reconciliation exists; the tables and
  indexes are prepared for F03, which must still prove the lock order and races.
- Constraint tests prove what the database rejects; they do not prove that service code always
  writes the right values.
- No managed PostgreSQL, cloud backup or deployment was used.

## Next step

F03 — queue, leases, events and reconciliation as one service layer over these tables.
