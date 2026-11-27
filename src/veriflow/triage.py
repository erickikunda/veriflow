"""Triage with durable reservations and abstention; only provider calls may run unlocked."""

import hashlib
import os
import subprocess
from dataclasses import dataclass
from uuid import uuid4

from pydantic import ValidationError
from sqlalchemy import func, select

from veriflow.bundles import canonical, get_bundle
from veriflow.claims import GATE_VERSION, assess_evidence, bundle_engine, requirements
from veriflow.domain import VeriFlowError
from veriflow.intake import now
from veriflow.models import (
    PROMPT_VERSION,
    Adapter,
    Decision,
    ModelConfig,
    RateLimited,
    request_body,
)
from veriflow.persistence import (
    DiscoveryCall,
    Run,
    TriageBudget,
    TriageCache,
    TriageCall,
    calls_may_be_in_flight,
    exclusive_worker,
)


def cost_micro_usd(input_tokens, output_tokens, config):
    # Integer arithmetic, rounded up; configured rates are micro-USD per 1,000 tokens.
    return (
        input_tokens * config.input_micro_usd_per_1k
        + output_tokens * config.output_micro_usd_per_1k
        + 999
    ) // 1000


def usage_cost(usage, config):
    """The charge for reported usage, or None when cache tokens have no configured price."""
    cached, written = usage.cached_input_tokens or 0, usage.cache_write_tokens or 0
    if not cached and not written:
        return cost_micro_usd(usage.input_tokens, usage.output_tokens, config)
    if config.provider == "openai":
        if config.cache_read_micro_usd_per_1k is None:
            # Charging cached tokens at the full rate never undercounts.
            return cost_micro_usd(usage.input_tokens, usage.output_tokens, config)
        full = max(usage.input_tokens - cached, 0)
        return (
            full * config.input_micro_usd_per_1k
            + cached * config.cache_read_micro_usd_per_1k
            + usage.output_tokens * config.output_micro_usd_per_1k
            + 999
        ) // 1000
    if config.cache_read_micro_usd_per_1k is None or config.cache_write_micro_usd_per_1k is None:
        return None
    return (
        usage.input_tokens * config.input_micro_usd_per_1k
        + cached * config.cache_read_micro_usd_per_1k
        + written * config.cache_write_micro_usd_per_1k
        + usage.output_tokens * config.output_micro_usd_per_1k
        + 999
    ) // 1000


def set_budget(store, run_id, limit_micro_usd, max_requests=None):
    if type(limit_micro_usd) is not int or not 0 <= limit_micro_usd <= 10**12:
        raise VeriFlowError("Budget must be an integer between 0 and 10^12 micro-USD")
    if max_requests is not None and (
        type(max_requests) is not int or not 0 <= max_requests <= 10000
    ):
        raise VeriFlowError("Request limit must be an integer between 0 and 10000")
    store.require_initialized()
    with exclusive_worker(store.root), store.transaction() as session:
        if session.get(Run, run_id) is None:
            raise VeriFlowError("Run not found")
        existing = session.get(TriageBudget, run_id)
        if existing and existing.limit_micro_usd != limit_micro_usd:
            raise VeriFlowError("Run budget is already fixed; changing it is not supported")
        if existing and max_requests is not None and existing.max_requests != max_requests:
            raise VeriFlowError("Run request limit is already fixed; changing it is not supported")
        if existing is None:
            session.add(
                TriageBudget(
                    run_id=run_id,
                    limit_micro_usd=limit_micro_usd,
                    max_requests=100 if max_requests is None else max_requests,
                )
            )
    return triage_report(store, run_id)


def triage_report(store, run_id, offset=0, limit=100):
    if offset < 0 or not 1 <= limit <= 1000:
        raise VeriFlowError("Invalid triage pagination")
    with store.transaction() as session:
        # An unmetered run records charges without a budget row; spend must stay readable.
        budget = session.get(TriageBudget, run_id)
        charged = session.scalar(
            select(func.coalesce(func.sum(TriageCall.charged_micro_usd), 0)).where(
                TriageCall.run_id == run_id
            )
        )
        discovery_charged = session.scalar(
            select(func.coalesce(func.sum(DiscoveryCall.charged_micro_usd), 0)).where(
                DiscoveryCall.run_id == run_id
            )
        )
        calls = list(
            session.scalars(
                select(TriageCall)
                .where(TriageCall.run_id == run_id)
                .order_by(TriageCall.created_at, TriageCall.id)
                .offset(offset)
                .limit(limit)
            )
        )
        total = session.scalar(
            select(func.count()).select_from(TriageCall).where(TriageCall.run_id == run_id)
        )
        discovery_total = session.scalar(
            select(func.count()).select_from(DiscoveryCall).where(DiscoveryCall.run_id == run_id)
        )
        # The request cap leaves out HTTP 429 rows; the ledger counts the same way.
        requests = counted_requests(session, run_id)
        return {
            "schema_version": "1",
            "run_id": run_id,
            "report_kind": "triage_ledger",
            "budget_micro_usd": budget.limit_micro_usd if budget else None,
            "metered": budget is not None,
            "accounted_micro_usd": charged + discovery_charged,
            "remaining_micro_usd": (
                max(0, budget.limit_micro_usd - charged - discovery_charged) if budget else None
            ),
            "overrun_micro_usd": (
                max(0, charged + discovery_charged - budget.limit_micro_usd) if budget else None
            ),
            "verified_finding_count": None,
            "total": total,
            "discovery_call_count": discovery_total,
            "request_count": requests,
            "max_requests": budget.max_requests if budget else None,
            "remaining_requests": max(0, budget.max_requests - requests) if budget else None,
            "offset": offset,
            "limit": limit,
            "calls": [
                {**call.result, "state": call.state, "accounted_micro_usd": call.charged_micro_usd}
                for call in calls
            ],
        }


# prepare_triage result: the budget is full only because of calls in flight; nothing stored.
DEFERRED = object()


@dataclass
class PendingTriage:
    """A reserved request whose provider call is not yet recorded; finish_triage closes it."""

    identity: str
    body: dict
    bundle: dict
    config: ModelConfig
    review_policy: str | None
    reservation: int
    result: dict
    # A verdict-cache hit: the stored decision to check again, and the digest to cache under.
    cached: dict | None = None
    evidence_sha256: str | None = None


VOLATILE = {
    "run_id",
    "repo_id",
    "snapshot_id",
    "attempt_id",
    "candidate_fingerprint",
    "bundle_id",
    "sarif_sha256",
}


def stable(value):
    """The value without run, snapshot and candidate identifiers, at any depth."""
    if isinstance(value, dict):
        return {k: stable(v) for k, v in value.items() if k not in VOLATILE}
    if isinstance(value, list):
        return [stable(item) for item in value]
    return value


def evidence_sha256(bundle, config_identity, adapter_identity, review_policy, preflight):
    """The verdict-cache key: the same evidence, model, prompt, gate and policy, in any run.

    Paths, line numbers and source text stay in the key, so moved or changed code misses.
    """
    return hashlib.sha256(
        canonical(
            {
                "bundle": stable(bundle),
                "config": config_identity,
                "adapter": adapter_identity,
                "prompt_version": PROMPT_VERSION,
                "gate_version": GATE_VERSION,
                "review_policy": review_policy,
                "review_preflight": stable(preflight),
            }
        )
    ).hexdigest()


def check_key(key):
    if not key.strip() or len(key) > 200:
        raise VeriFlowError("Triage key must contain 1–200 characters")


def triage(
    store,
    bundle_id: str,
    config: ModelConfig,
    adapter: Adapter,
    key: str,
    *,
    review_policy=None,
    unmetered=False,
    allow_degraded_evidence=False,
):
    check_key(key)
    store.require_initialized()
    # The worker lock covers the provider call, so no other worker can see this row running.
    with exclusive_worker(store.root):
        pending = _prepare(
            store,
            bundle_id,
            config,
            adapter,
            key,
            review_policy=review_policy,
            unmetered=unmetered,
            allow_degraded_evidence=allow_degraded_evidence,
            sweep=True,
            defer=False,
        )
        if not isinstance(pending, PendingTriage):
            return pending
        return _finish(store, pending, lambda: adapter.invoke(pending.body))


def prepare_triage(
    store,
    bundle_id: str,
    config: ModelConfig,
    adapter: Adapter,
    key: str,
    *,
    review_policy=None,
    unmetered=False,
    allow_degraded_evidence=False,
    defer=False,
    cache=False,
):
    """Reserve one request under the worker lock, for a provider call made without it.

    Returns a final result when no provider call is due, otherwise a PendingTriage. It does not
    mark running rows unknown, because they may be in flight; call mark_interrupted first.
    With defer, a budget that only calls in flight fill returns DEFERRED and stores nothing.
    """
    check_key(key)
    store.require_initialized()
    with exclusive_worker(store.root):
        return _prepare(
            store,
            bundle_id,
            config,
            adapter,
            key,
            review_policy=review_policy,
            unmetered=unmetered,
            allow_degraded_evidence=allow_degraded_evidence,
            sweep=False,
            defer=defer,
            cache=cache,
        )


def finish_triage(store, pending, outcome, wait_seconds=0):
    """Record a provider outcome under the worker lock; outcome returns the reply or raises.

    The reply may already be charged, so a caller can wait_seconds for a busy lock.
    """
    with exclusive_worker(store.root, wait_seconds):
        return _finish(store, pending, outcome)


def mark_interrupted(store, run_id):
    """Mark the run's running rows unknown, as after a crash; each keeps its reservation.

    Only the holder of calls_in_flight, or a caller that knows no call is in flight, may call it.
    """
    store.require_initialized()
    with exclusive_worker(store.root), store.transaction() as session:
        return _sweep(session, run_id)


def counted_requests(session, run_id):
    """Triage and discovery requests of the run; an HTTP 429 was not processed and is left out."""
    return session.scalar(
        select(func.count())
        .select_from(TriageCall)
        .where(
            TriageCall.run_id == run_id,
            TriageCall.state != "rate_limited",
            # A verdict-cache hit sent nothing to a provider.
            func.coalesce(TriageCall.result["source"].as_string(), "") != "cache",
        )
    ) + session.scalar(
        select(func.count())
        .select_from(DiscoveryCall)
        .where(DiscoveryCall.run_id == run_id, DiscoveryCall.state != "rate_limited")
    )


def _sweep(session, run_id):
    swept = 0
    for prior in session.scalars(
        select(TriageCall).where(TriageCall.run_id == run_id, TriageCall.state == "running")
    ):
        prior.state = "unknown"
        prior.result = {**prior.result, "reason": "interrupted; reservation retained"}
        swept += 1
    return swept


def _prepare(
    store,
    bundle_id,
    config,
    adapter,
    key,
    *,
    review_policy,
    unmetered,
    allow_degraded_evidence,
    sweep,
    defer,
    cache=False,
):
    bundle = get_bundle(store, bundle_id)
    if bundle["classification"] not in config.allowed_classifications:
        raise VeriFlowError("Bundle classification is not allowed by model policy")
    if config.provider != "replay":
        if not config.allow_source_transmission:
            raise VeriFlowError("Live source transmission is disabled")
        if config.provider in {"openai", "anthropic"} and not os.environ.get(config.api_key_env):
            raise VeriFlowError(
                "Set the configured API-key environment variable before live triage"
            )
    preflight = None
    if review_policy is not None:
        from veriflow.joern_claims import require_policy, review_preflight

        require_policy(review_policy, store)
        preflight = review_preflight(bundle, review_policy, store)
    body = request_body(bundle, config, review_policy=review_policy, store=store)
    # Preserve existing replay/cloud idempotency hashes when adding local-only settings.
    policy_identity = config.model_dump(
        exclude={"ollama_context_tokens"} if config.provider != "ollama" else set()
    )
    digest = hashlib.sha256(
        canonical(
            {
                "body": body,
                "config": policy_identity,
                "adapter": adapter.identity,
                "prompt_version": PROMPT_VERSION,
                "gate_version": GATE_VERSION,
                **(
                    {"review_policy": review_policy, "review_preflight": preflight}
                    if review_policy is not None
                    else {}
                ),
            }
        )
    ).hexdigest()
    evidence = (
        evidence_sha256(bundle, policy_identity, adapter.identity, review_policy, preflight)
        if cache
        else None
    )
    # Deliberately conservative estimate; includes schema, prompt and framing allowance.
    estimated_input = len(canonical(body)) + 4096
    reservation = cost_micro_usd(estimated_input, config.max_output_tokens, config)
    run_id = bundle["run_id"]
    with store.transaction() as session:
        # A pipeline with calls in flight owns its running rows; they are not interrupted.
        if sweep and not calls_may_be_in_flight(store.root):
            _sweep(session, run_id)
        existing = session.scalar(
            select(TriageCall).where(TriageCall.run_id == run_id, TriageCall.request_key == key)
        )
        if existing:
            if existing.request_sha256 != digest:
                raise VeriFlowError("Triage key was already used for a different request")
            return {
                **existing.result,
                "state": existing.state,
                "accounted_micro_usd": existing.charged_micro_usd,
            }
        budget = session.get(TriageBudget, run_id)
        if budget is None and not unmetered:
            raise VeriFlowError("Configure a run triage budget before requesting triage")
        degraded = []
        if bundle["status"] != "ready":
            degraded.append("bundle_" + ";".join(bundle.get("gaps", []) or ["partial"]))
        if not bundle["snippets"]:
            degraded.append("no_snippets")
        if preflight is not None and not preflight["passed"]:
            degraded.append("preflight_" + preflight["status"])
        unsupported = (
            preflight is None
            and not requirements(bundle["rule_id"], bundle_engine(bundle))["supported"]
        )
        blocked = (degraded or unsupported) and not allow_degraded_evidence
        hit = None
        if evidence is not None and not blocked:
            entry = session.get(TriageCache, evidence)
            source = session.get(TriageCall, entry.call_id) if entry else None
            if source is not None and (source.result or {}).get("decision"):
                hit = source
        requests = counted_requests(session, run_id)
        if hit is None and not unmetered and requests >= budget.max_requests:
            raise VeriFlowError("Run triage request limit exhausted; no provider was invoked")
        spent = session.scalar(
            select(func.coalesce(func.sum(TriageCall.charged_micro_usd), 0)).where(
                TriageCall.run_id == run_id
            )
        ) + session.scalar(
            select(func.coalesce(func.sum(DiscoveryCall.charged_micro_usd), 0)).where(
                DiscoveryCall.run_id == run_id
            )
        )
        state = "running"
        if hit is not None:
            # Nothing is sent, so nothing is reserved; the decision is checked again in _finish.
            reservation = 0
        elif degraded and not allow_degraded_evidence:
            state, reservation = "incomplete_evidence", 0
        elif unsupported and not allow_degraded_evidence:
            state, reservation = "unsupported_rule", 0
        elif not unmetered and spent + reservation > budget.limit_micro_usd:
            # Calls in flight hold full reservations; decide again once their charges are known.
            if defer and session.scalar(
                select(func.count())
                .select_from(TriageCall)
                .where(TriageCall.run_id == run_id, TriageCall.state == "running")
            ):
                return DEFERRED
            state, reservation = "budget_exhausted", 0
        identity = str(uuid4())
        result = {
            "schema_version": "1",
            "triage_id": identity,
            "run_id": run_id,
            "bundle_id": bundle_id,
            "candidate_fingerprint": bundle["candidate_fingerprint"],
            "request_sha256": digest,
            "prompt_version": PROMPT_VERSION,
            "gate_version": GATE_VERSION,
            "provider": config.provider,
            "model": config.model,
            "created_at": now(),
            "input_micro_usd_per_1k": config.input_micro_usd_per_1k,
            "output_micro_usd_per_1k": config.output_micro_usd_per_1k,
            "max_output_tokens": config.max_output_tokens,
            "classification": bundle["classification"],
            "config_sha256": hashlib.sha256(canonical(policy_identity)).hexdigest(),
            "adapter_identity": adapter.identity,
            "simulated": config.provider == "replay",
            "reserved_micro_usd": reservation,
            "estimated_input_tokens": estimated_input,
            "usage": None,
            "decision": None,
            "disposition": "abstain",
            "verified": False,
            "evidence_degraded": sorted(degraded),
            "unsupported_rule_accepted": bool(unsupported and allow_degraded_evidence),
            "metered": not unmetered,
        }
        if hit is not None:
            result.update(source="cache", cached_from=hit.id, adapter_identity="verdict-cache")
        if review_policy is not None:
            result.update(
                review_policy=review_policy,
                engine_id=bundle_engine(bundle),
                review_preflight=preflight,
            )
        session.add(
            TriageCall(
                id=identity,
                run_id=run_id,
                bundle_id=bundle_id,
                request_key=key,
                request_sha256=digest,
                state=state,
                created_at=result["created_at"],
                charged_micro_usd=reservation,
                result=result,
            )
        )
    if state != "running":
        return {**result, "state": state, "accounted_micro_usd": 0}
    return PendingTriage(
        identity,
        body,
        bundle,
        config,
        review_policy,
        reservation,
        result,
        cached=dict(hit.result["decision"]) if hit is not None else None,
        evidence_sha256=evidence,
    )


def cached_reply(pending):
    """The stored decision as a zero-usage reply; _finish gates it as it would a live reply."""
    from veriflow.models import Reply, Usage

    return Reply(
        status="completed",
        decision=Decision.model_validate(pending.cached),
        usage=Usage(input_tokens=0, output_tokens=0),
    )


def _finish(store, pending, outcome):
    identity, bundle, config = pending.identity, pending.bundle, pending.config
    review_policy, reservation, result = pending.review_policy, pending.reservation, pending.result
    charged = reservation
    try:
        reply = outcome()
        state = reply.status
        priced = usage_cost(reply.usage, config) if reply.usage is not None else None
        if reply.usage is not None:
            result["usage"] = reply.usage.model_dump(exclude_none=True)
        if priced is not None:
            charged = priced
        if reply.status == "completed" and reply.decision is not None:
            decision = Decision.model_validate(reply.decision.model_dump())
            allowed = {snippet["id"] for snippet in bundle["snippets"]}
            if not set(decision.evidence_ids).issubset(allowed) or (
                decision.verdict != "abstain" and not decision.evidence_ids
            ):
                state = "invalid_citations"
            elif not decision.rationale.strip() or (
                decision.verdict == "likely_false_positive" and not decision.counterevidence.strip()
            ):
                state = "invalid_rationale"
            else:
                result.update(decision=decision.model_dump(), disposition=decision.verdict)
                if review_policy is not None:
                    from veriflow.joern_claims import assess_review_evidence

                    gate = assess_review_evidence(bundle, decision, review_policy, store)
                else:
                    gate = assess_evidence(bundle, decision)
                result["evidence_gate"] = gate
                if decision.verdict != "abstain" and not gate["passed"]:
                    # Keep the model's rationale for an operator; never treat it as verified.
                    state = "evidence_rejected"
                    result["disposition"] = "abstain"
                if result["evidence_degraded"] and decision.verdict != "abstain":
                    state = "advisory_unverified"
                    result["disposition"] = "abstain"
        elif reply.status == "completed":
            state = "invalid_output"
        if charged > reservation:
            state = "reservation_exceeded"
            result["disposition"] = "abstain"
        if reply.usage is None:
            result["accounting_note"] = "Usage missing; full reservation retained"
        elif priced is None:
            result["accounting_note"] = "Cache tokens without a configured price; reservation kept"
    except RateLimited:
        # HTTP 429 means the provider did not process the request: nothing to charge.
        state, charged = "rate_limited", 0
        result["accounting_note"] = "Provider answered HTTP 429; reservation released"
    except (ValidationError, ValueError, TypeError, KeyError, AttributeError):
        state = "invalid_output"
    except (OSError, VeriFlowError, subprocess.SubprocessError):
        # Includes timeouts and ambiguous transport errors; do not retry or release.
        state = "unknown"
    with store.transaction() as session:
        call = session.get(TriageCall, identity)
        call.state, call.charged_micro_usd, call.result = state, charged, result
        # Cache only a decision that a provider returned and that was within its reservation.
        if (
            pending.evidence_sha256 is not None
            and pending.cached is None
            and result.get("decision")
            and state != "reservation_exceeded"
            and session.get(TriageCache, pending.evidence_sha256) is None
        ):
            session.add(
                TriageCache(
                    evidence_sha256=pending.evidence_sha256, call_id=identity, created_at=now()
                )
            )
    return {**result, "state": state, "accounted_micro_usd": charged}
