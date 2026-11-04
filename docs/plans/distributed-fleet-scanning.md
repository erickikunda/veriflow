# Distributed fleet scanning (proposal)

Status: proposal. Nothing in this document is implemented. It changes the current
single-operator, local-only scope of VeriFlow and needs review before any slice starts.

Goal: scan 1000+ repositories per day, and track, monitor and analyze all scans from one
central place.

## Summary

A distributed design is necessary. But the orchestrator should not push work to pods.
Workers should pull work from a central queue with leases. The orchestrator stays thin: it
enqueues work, sets priorities, enforces global budgets and serves status.

## 1. Capacity math first

1000 repos per day is approximately 42 repos per hour, or one repo every 86 seconds.

| Average time per repo (all stages) | Concurrent workers needed | With 2× headroom |
|---|---|---|
| 5 min | ~4 | ~8 |
| 15 min | ~11 | ~22 |
| 45 min | ~32 | ~64 |

Measure real stage durations with `pipeline_timing.py` on a representative sample of repos.
If the average is low, one large host with 8–16 worker processes can be sufficient. Use the
same queue design so that the move to a cluster later costs nothing.

## 2. Pull-based leases, not push dispatch

In a push model, pods register with an orchestrator and the orchestrator assigns scans. The
orchestrator must then track pod liveness, recover scans from dead pods and rebalance work.
That is the difficult part of a distributed scheduler, and Kubernetes already does most of it.

Recommended model:

- **Central job table in Postgres.** Workers claim jobs with
  `SELECT … FOR UPDATE SKIP LOCKED`.
- **Leases with heartbeats.** A worker that holds a job extends its lease periodically. When a
  lease expires, the job goes back to the queue. This replaces `exclusive_worker`, which is a
  local OS file lock by design, not a distributed lease.
- **Retries and a dead-letter state.** Each job has a maximum attempt count. A job that keeps
  failing goes to a `dead` state that the operator can see.
- **Thin orchestrator.** It enqueues work (CSV manifests, schedules, webhooks), sets
  priorities, enforces global budgets and serves the status API. It does not track pods.

Scaling then means a change to the replica count. The lease timeout recovers a crashed pod.
If long multi-step workflows with complex resume logic become necessary later, Temporal is the
upgrade path. It is not recommended for the first step.

## 3. Split jobs by stage, not by repo

The pipeline stages are already durable and retrievable by ID, so each stage can be a separate
job type. The stages need very different resources:

| Stage | Resource profile | Pool |
|---|---|---|
| Acquisition (Git/GCS) | Network, low CPU | Small pool with network egress |
| Indexing (tree-sitter) | CPU, short | General pool |
| Joern CPG build + profile scans | High memory (JVM), long | Large-memory pool; one job per (language, profile), as `scan_selected` fans out now |
| Evidence gates + LLM triage | Network-bound, budget-bound | Small pool with a **global** rate and budget limit |
| Reports | Light | General pool |

Two benefits:

- A large-memory Joern pod does not wait idle for LLM responses.
- Each pool scales on its own queue depth.

**The LLM budget must become central.** Today each run has its own micro-USD budget and
request cap. With 50 workers, per-run caps do not limit total spend. Add a global budget ledger
(or token bucket) in Postgres. Workers must reserve budget before each provider call.

## 4. State and storage changes

- **SQLite → Postgres.** Alembic and SQLAlchemy make this mostly mechanical. SQLite-specific
  code paths are the main risk.
- **Local artifact store → object storage (S3 / GCS / MinIO).** Snapshots and reports are
  already content-addressed and immutable, so they map directly to object keys. Identical
  state reuses a report, which also deduplicates work across workers.
- **Keep the offline scan boundary.** Today acquisition is networked and scanning is offline.
  In Kubernetes, enforce this with a NetworkPolicy: scan pods may reach only Postgres and the
  object store. A stricter option removes DB access from scan pods: they read inputs from the
  object store, write outputs to it, and a coordinator records results. This costs more work;
  decide based on the threat model.

## 5. Central tracking and monitoring

- **Postgres is the single source of truth** for job state, attempts, leases, durations and
  failures.
- **Prometheus metrics** from each worker: queue depth per stage, stage duration, lease
  expiries, retries, LLM spend. Show them in Grafana.
- **Read-only status API or CLI** (for example `veriflow fleet status`) for per-repo and
  per-batch progress.
- **Coverage gaps stay visible in the aggregate view.** A fleet dashboard can easily show
  "findings: 0" for a repo whose Joern profile timed out. Every repo row must show which
  (language, profile) pairs completed, failed or were skipped. "Zero findings never means
  clean" must hold at fleet level too.

## 6. Reduce the work, not only scale it

- **Skip unchanged inputs.** If the commit or archive hash and the profile catalog version are
  unchanged since the last scan, reuse the result. If most daily scans are rescans, this can
  remove a large part of the load.
- **Cache CPGs by snapshot hash** (see the in-progress `joern_cpg.py`). The CPG build is often
  the most expensive step.
- **Per-stage timeouts.** Without them, one very large repo can block a worker for hours. A
  timeout must produce an explicit "incomplete" record, not a silent gap.

## Suggested order

1. Measure per-stage timing on approximately 50 representative repos.
2. Move to Postgres and object storage, still on one host.
3. Add the job table with leases, and run N worker processes on that host.
4. Add the global LLM budget ledger.
5. Containerize the worker pools for Kubernetes and autoscale on queue depth (for example
   with KEDA).
6. Add metrics, the fleet dashboard and the status API.

Steps 1–4 give most of the throughput with low operational risk. Step 5 is mostly
configuration once the queue model exists.

## Non-claims

- No throughput number in this document is measured. The capacity table is arithmetic on
  assumed averages.
- A distributed fleet does not change what a scan establishes. Output stays discovery-only
  candidates, never verdicts.
- This proposal does not update `docs/architecture/system-design.md`. That update belongs to
  the first slice that implements part of it.
