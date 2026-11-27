"""PR-scan API service: tokens, the SQLite queue, one local worker and run views; no HTTP."""

import hashlib
import json
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Annotated, Literal
from uuid import NAMESPACE_URL, uuid4, uuid5

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select

from veriflow import joern_profiles, pr_scan_cwes
from veriflow.bundles import canonical, get_bundle
from veriflow.csv_pipeline import PipelineOptions, config_digest, safe_error
from veriflow.domain import VeriFlowError
from veriflow.github_pr import client_for, parse_pr_url, resolve_pull
from veriflow.llm_discovery import DISCOVERY_SUFFIXES, DiscoveryOptions
from veriflow.persistence import (
    ApiToken,
    EvidenceBundle,
    PrComment,
    PrScanEvent,
    PrScanRequest,
    TriageCall,
)
from veriflow.pr_scan import (
    NOTICE,
    ScanCancelled,
    ScanHooks,
    changed_languages,
    plan_profiles,
    scan_pull_request,
)
from veriflow.pr_scan_config import check_patterns, read_token

TOKEN_PREFIX = "vfpr_"
TOKEN = re.compile(r"vfpr_[A-Za-z0-9_-]{43}")
IDEMPOTENCY_KEY = re.compile(r"[\x21-\x7e]{1,200}")
QUEUED, RUNNING = "queued", "running"
FINAL = {"completed", "completed_with_gaps", "no_supported_cwe", "failed", "cancelled"}
REUSABLE = {"completed", "completed_with_gaps", "no_supported_cwe"}
REPORT_FORMATS = {"json", "markdown", "html", "scan-csv", "candidates-csv", "sarif"}
MAX_PAGE = 100
COMMENT_ATTEMPTS = 3
sleep = time.sleep


class ApiError(VeriFlowError):
    """An expected API failure with an HTTP status; the message never repeats input."""

    def __init__(self, status, code, message, field=None, headers=None):
        super().__init__(message)
        self.status, self.code, self.field, self.headers = status, code, field, headers or {}

    def body(self):
        error = {"code": self.code, "message": str(self)}
        if self.field:
            error["field"] = self.field
        return {"error": error}


def now():
    return datetime.now(UTC).isoformat(timespec="microseconds")


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Trigger(StrictModel):
    """Audit only: who or what asked for the scan; never used for authorization."""

    source: Literal["api", "github_action"] = "api"
    event: Annotated[str, Field(max_length=64, pattern=r"^[a-z_]*$")] = ""
    actor: Annotated[str, Field(max_length=100, pattern=r"^[A-Za-z0-9\[\]_-]*$")] = ""
    workflow_run_url: Annotated[str, Field(max_length=500, pattern=r"^(https://\S+)?$")] = ""


class ScanRequestBody(StrictModel):
    pr_url: Annotated[str, Field(min_length=1, max_length=2048)]
    cwes: Annotated[list[Annotated[str, Field(max_length=16)]], Field(max_length=64)] | None = None
    cwe_mode: Literal["add", "replace"] = "add"
    triage_scope: Literal["relevant", "all"] = "relevant"
    comment: bool = False
    trigger: Trigger | None = None
    wait_seconds: Annotated[int, Field(ge=0, le=60)] = 0


class PreviewBody(StrictModel):
    pr_url: Annotated[str, Field(min_length=1, max_length=2048)]
    cwes: Annotated[list[Annotated[str, Field(max_length=16)]], Field(max_length=64)] | None = None
    cwe_mode: Literal["add", "replace"] = "add"


# Tokens


def create_token(store, label, patterns, may_comment=False, rate_limit_per_minute=60):
    """A new token, shown only in this return value; the database keeps its SHA-256."""
    if not isinstance(label, str) or not 1 <= len(label) <= 100:
        raise VeriFlowError("A token label needs 1-100 characters")
    if not 1 <= rate_limit_per_minute <= 10_000:
        raise VeriFlowError("The rate limit must be 1-10000 requests per minute")
    patterns = check_patterns(patterns)
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    record = ApiToken(
        id=str(uuid4()),
        token_sha256=hashlib.sha256(token.encode()).hexdigest(),
        label=label,
        repo_patterns=patterns,
        may_comment=may_comment,
        rate_limit_per_minute=rate_limit_per_minute,
        disabled=False,
        created_at=now(),
    )
    with store.transaction() as session:
        session.add(record)
    return {**token_view(record), "token": token, "notice": "Shown once; store it now."}


def token_view(record):
    return {
        "token_id": record.id,
        "label": record.label,
        "repo_patterns": record.repo_patterns,
        "may_comment": record.may_comment,
        "rate_limit_per_minute": record.rate_limit_per_minute,
        "disabled": record.disabled,
        "created_at": record.created_at,
    }


def list_tokens(store):
    with store.transaction() as session:
        rows = session.scalars(select(ApiToken).order_by(ApiToken.created_at, ApiToken.id))
        return {"schema_version": "1", "tokens": [token_view(row) for row in rows]}


def disable_token(store, token_id):
    with store.transaction() as session:
        record = session.get(ApiToken, token_id)
        if record is None:
            raise VeriFlowError("API token not found")
        record.disabled = True
        return token_view(record)


def allowed(token, repository):
    return any(fnmatchcase(repository, pattern) for pattern in token["repo_patterns"])


class RateLimiter:
    def __init__(self):
        self.calls = defaultdict(deque)
        self.lock = threading.Lock()

    def check(self, token):
        moment = time.monotonic()
        with self.lock:
            window = self.calls[token["token_id"]]
            while window and moment - window[0] >= 60:
                window.popleft()
            if len(window) >= token["rate_limit_per_minute"]:
                retry = max(1, int(60 - (moment - window[0])) + 1)
                raise ApiError(
                    429,
                    "rate_limited",
                    "Too many requests for this token",
                    headers={"Retry-After": str(retry)},
                )
            window.append(moment)


# The service


class Service:
    """One state directory, one PR-scan config and one worker thread."""

    def __init__(self, store, config, *, client_factory=None, environ=None, options=None):
        if config.service is None:
            raise VeriFlowError("The PR-scan configuration needs a service section to serve")
        self.store, self.config, self.environ = store, config, environ
        self.settings = config.service
        self.client_factory = client_factory or client_for
        self.options = options or self._options()
        self.digest = hashlib.sha256(
            canonical(
                [
                    config_digest(self.options.config),
                    config_digest(self.options.discovery.config)
                    if self.options.discovery
                    else None,
                    self.settings.budget_micro_usd,
                    self.settings.max_requests,
                ]
            )
        ).hexdigest()
        self.root = store.root / "pr-scans"
        self.wake = threading.Event()
        self.finished = threading.Condition()
        self.stopping = threading.Event()
        self.limiter = RateLimiter()
        self.worker = None
        from veriflow.pr_scan_oidc import KeyCache

        self.oidc_keys = KeyCache()

    def _options(self):
        from veriflow.models import ReplayAdapter, live_adapter
        from veriflow.models import read_config as read_model_config

        settings = self.settings
        model = read_model_config(settings.advisory_config)
        adapter = (
            ReplayAdapter(settings.advisory_replay)
            if model.provider == "replay"
            else live_adapter(model)
        )
        discovery = None
        if settings.discovery_config is not None:
            discovery = DiscoveryOptions(
                read_model_config(settings.discovery_config),
                Path(settings.discovery_replay) if settings.discovery_replay else None,
                "pr-scan",
            )
        return PipelineOptions(
            config=model,
            adapter=adapter,
            joern_home=Path(settings.joern_home),
            joern_repair_dir=Path(settings.joern_repair_dir) if settings.joern_repair_dir else None,
            rust_home=Path(settings.rust_home) if settings.rust_home else None,
            unmetered=False,
            discovery=discovery,
            extraction_timeout=settings.extraction_timeout_seconds,
            query_timeout=settings.query_timeout_seconds,
            budget_micro_usd=settings.budget_micro_usd,
            max_requests=settings.max_requests,
            check_connectivity=settings.check_connectivity,
            triage_concurrency=settings.triage_concurrency,
            joern_heap_mb=settings.joern_heap_mb,
            verdict_cache=settings.verdict_cache,
        )

    # Lifecycle

    def start(self):
        self.store.initialize()
        self.root.mkdir(exist_ok=True, mode=0o700)
        self.recover()
        self.worker = threading.Thread(target=self._loop, name="pr-scan-worker", daemon=True)
        self.worker.start()

    def stop(self, timeout=None):
        self.stopping.set()
        self.wake.set()
        if self.worker is not None:
            self.worker.join(timeout)

    def recover(self):
        """Rows left running by a stopped process go back to the queue and resume in place."""
        with self.store.transaction() as session:
            rows = session.scalars(select(PrScanRequest).where(PrScanRequest.state == RUNNING))
            for row in rows:
                row.state = QUEUED
                self._event(session, row.id, "requeued_after_restart", {"attempts": row.attempts})

    # Authentication

    def authenticate(self, authorization):
        if not authorization or not authorization.startswith("Bearer "):
            raise ApiError(401, "unauthenticated", "A bearer token is required")
        value = authorization.removeprefix("Bearer ").strip()
        from veriflow.pr_scan_oidc import OidcRejected, looks_like_jwt

        if looks_like_jwt(value) and any(h.oidc is not None for h in self.config.hosts):
            try:
                token = self.oidc_principal(value)
            except OidcRejected as exc:
                raise ApiError(401, "unauthenticated", str(exc)) from None
            self.limiter.check(token)
            return token
        if not TOKEN.fullmatch(value):
            raise ApiError(401, "unauthenticated", "The bearer token is not valid")
        digest = hashlib.sha256(value.encode()).hexdigest()
        with self.store.transaction() as session:
            record = session.scalar(select(ApiToken).where(ApiToken.token_sha256 == digest))
            if record is None or record.disabled:
                raise ApiError(401, "unauthenticated", "The bearer token is not valid")
            token = token_view(record)
        self.limiter.check(token)
        return token

    def oidc_principal(self, value):
        """The principal of a verified workflow token: its own repository and nothing else.

        It is kept as a token row so runs, rate limits and disabling work as for API tokens.
        """
        from veriflow.pr_scan_oidc import OidcRejected, verify

        host, identity, _ = verify(
            value, self.config.hosts, self.client_factory, self.config.limits, self.oidc_keys
        )
        name = f"oidc:{identity}"
        with self.store.transaction() as session:
            record = session.get(ApiToken, str(uuid5(NAMESPACE_URL, name)))
            if record is None:
                record = ApiToken(
                    id=str(uuid5(NAMESPACE_URL, name)),
                    token_sha256=hashlib.sha256(name.encode()).hexdigest(),
                    label=f"oidc {identity}"[:100],
                    disabled=False,
                    created_at=now(),
                    repo_patterns=[identity],
                    may_comment=host.oidc.may_comment,
                    rate_limit_per_minute=host.oidc.rate_limit_per_minute,
                )
                session.add(record)
            elif record.disabled:
                raise OidcRejected("This repository's OIDC access is disabled")
            record.repo_patterns = [identity]
            record.may_comment = host.oidc.may_comment
            record.rate_limit_per_minute = host.oidc.rate_limit_per_minute
            return {**token_view(record), "kind": "oidc"}

    # Submission

    def _ref(self, pr_url, token):
        try:
            ref = parse_pr_url(pr_url, self.config)
        except VeriFlowError as exc:
            raise ApiError(400, "invalid_pr_url", str(exc), "pr_url") from None
        if not allowed(token, ref.identity):
            raise ApiError(403, "repository_not_allowed", "This token may not scan the repository")
        return ref

    def _resolve(self, cwes, mode):
        try:
            return pr_scan_cwes.resolve(self.config.default_cwes, cwes, mode)
        except VeriFlowError as exc:
            raise ApiError(422, "invalid_cwes", str(exc), "cwes") from None

    def catalog_unsupported(self, effective):
        """CWEs with no route in any language VeriFlow scans; the result refines this."""
        languages = sorted(set(joern_profiles.LANGUAGES) | set(DISCOVERY_SUFFIXES))
        return pr_scan_cwes.support(effective, languages, self.store)["unsupported_cwes"]

    def submit(self, token, body, idempotency_key=None):
        """Queue one scan; no network call. Returns (http_status, document)."""
        if idempotency_key is not None and not IDEMPOTENCY_KEY.fullmatch(idempotency_key):
            raise ApiError(400, "invalid_idempotency_key", "Idempotency-Key is malformed")
        ref = self._ref(body.pr_url, token)
        resolved = self._resolve(body.cwes, body.cwe_mode)
        if body.comment:
            self._may_comment(token, ref.host)
        request = {
            "pr_url": ref.url,
            "repository": ref.identity,
            "number": ref.number,
            "cwes": resolved["requested"],
            "cwe_mode": body.cwe_mode,
            "effective_cwes": resolved["effective"],
            "triage_scope": body.triage_scope,
            "comment": body.comment,
        }
        body_sha = hashlib.sha256(canonical(request)).hexdigest()
        if body.trigger is not None:
            request["trigger"] = body.trigger.model_dump()
        dedup = hashlib.sha256(
            canonical(
                [
                    ref.identity,
                    ref.number,
                    resolved["effective"],
                    body.triage_scope,
                    body.comment,
                    self.digest,
                ]
            )
        ).hexdigest()
        deduplicated = False
        with self.store.transaction() as session:
            row = None
            if idempotency_key is not None:
                row = session.scalar(
                    select(PrScanRequest).where(
                        PrScanRequest.token_id == token["token_id"],
                        PrScanRequest.idempotency_key == idempotency_key,
                    )
                )
                if row is not None and row.body_sha256 != body_sha:
                    raise ApiError(
                        409,
                        "idempotency_conflict",
                        "Idempotency-Key was already used for a different request",
                    )
            if row is None:
                # Only a queued run absorbs a duplicate: it reads the newest head when it starts.
                # A running run may be scanning an older head, so a new push gets a new run.
                row = session.scalar(
                    select(PrScanRequest)
                    .where(PrScanRequest.dedup_key == dedup, PrScanRequest.state == QUEUED)
                    .order_by(PrScanRequest.created_at)
                    .limit(1)
                )
                deduplicated = row is not None
            if row is None:
                depth = session.scalar(
                    select(func.count())
                    .select_from(PrScanRequest)
                    .where(PrScanRequest.state.in_([QUEUED, RUNNING]))
                )
                if depth >= self.settings.max_queue_depth:
                    raise ApiError(
                        503,
                        "queue_full",
                        "The scan queue is full; try again later",
                        headers={"Retry-After": "30"},
                    )
                row = self._insert(session, token, idempotency_key, body_sha, dedup, request)
            run_id = row.id
        self.wake.set()
        return self._accepted(run_id, token, body.wait_seconds, deduplicated)

    def _insert(self, session, token, idempotency_key, body_sha, dedup, request, data=None):
        row = PrScanRequest(
            id=str(uuid4()),
            token_id=token["token_id"],
            idempotency_key=idempotency_key,
            body_sha256=body_sha,
            dedup_key=dedup,
            repository=request["repository"],
            number=request["number"],
            pr_url=request["pr_url"],
            request=request,
            state=QUEUED,
            attempts=0,
            cancel_requested=False,
            created_at=now(),
            comment_state="pending" if request.get("comment") else "not_requested",
        )
        session.add(row)
        session.flush()
        self._event(session, row.id, "queued", data or {})
        return row

    def _accepted(self, run_id, token, wait_seconds, deduplicated=False):
        wait = min(wait_seconds, self.settings.max_wait_seconds)
        state = self.wait_for(run_id, wait) if wait else self.status(run_id, token)["state"]
        status = self.status(run_id, token)
        document = {
            "run_id": run_id,
            "state": status["state"],
            "status_url": f"/v1/pr-scans/{run_id}",
            "result_url": f"/v1/pr-scans/{run_id}/result",
            "effective_cwes": status["request"]["effective_cwes"],
            "unsupported_cwes": self.catalog_unsupported(status["request"]["effective_cwes"]),
            "deduplicated": deduplicated,
        }
        if state in FINAL:
            document["result"] = self.result(run_id, token)
            return 200, document
        return 202, document

    def wait_for(self, run_id, seconds):
        deadline = time.monotonic() + seconds
        with self.finished:
            while True:
                state = self._state(run_id)
                remaining = deadline - time.monotonic()
                if state in FINAL or remaining <= 0:
                    return state
                self.finished.wait(remaining)

    def preview(self, token, body):
        """Resolve the pull request and the plan; no archive, scan or model call."""
        ref = self._ref(body.pr_url, token)
        resolved = self._resolve(body.cwes, body.cwe_mode)
        host = self.config.host(ref.host)
        try:
            pull = resolve_pull(
                ref,
                host,
                read_token(host, self.environ),
                self.client_factory(host),
                self.config.limits,
            )
        except VeriFlowError as exc:
            raise ApiError(502, "github_failed", str(exc)) from None
        languages = changed_languages(pull)
        support = pr_scan_cwes.support(resolved["effective"], languages, self.store)
        plan = plan_profiles(support, self.store)
        return {
            "schema_version": "1",
            "pull_request": {
                k: pull[k]
                for k in ("url", "repository", "number", "base_sha", "head_sha", "state", "draft")
            }
            | {
                "changed_files": len(pull["files"]),
                "file_list_complete": pull["file_list_complete"],
            },
            "cwes": {**resolved, **{k: support[k] for k in ("supported_cwes", "unsupported_cwes")}},
            "support": support["support"],
            "languages": languages,
            "planned_profiles": [
                {"language": language, "discovery_profile": profile or "default"}
                for language, profile in plan
            ],
            "llm_discovery": self.options.discovery is not None,
            "budget_micro_usd": self.settings.budget_micro_usd,
            "max_requests": self.settings.max_requests,
            "reusable_run": self._reusable(
                self._request_key(ref.identity, ref.number, pull, resolved["effective"], "relevant")
            ),
            "notice": "A preview runs no scan and no model call.",
        }

    def _may_comment(self, token, host_name):
        if not self.config.host(host_name).comments_enabled:
            raise ApiError(
                403, "comment_not_allowed", "PR comments are not enabled for this GitHub host"
            )
        if not token["may_comment"]:
            raise ApiError(403, "comment_not_allowed", "This token may not request PR comments")

    # Views

    def _row(self, session, run_id, token):
        row = session.get(PrScanRequest, run_id)
        if row is None or not allowed(token, row.repository):
            raise ApiError(404, "not_found", "PR scan not found")
        return row

    def _state(self, run_id):
        with self.store.transaction() as session:
            row = session.get(PrScanRequest, run_id)
            return row.state if row else None

    def status(self, run_id, token):
        with self.store.transaction() as session:
            row = self._row(session, run_id, token)
            events = session.scalar(
                select(func.count())
                .select_from(PrScanEvent)
                .where(PrScanEvent.request_id == row.id)
            )
            view = row_view(row)
        view["events"] = events
        view["last_step"] = last_step(self.root / run_id)
        view["as_of"] = now()
        return view

    def result(self, run_id, token):
        with self.store.transaction() as session:
            row = self._row(session, run_id, token)
            state, digest = row.state, row.result_sha256
        if state not in FINAL:
            raise ApiError(409, "not_final", f"The scan is {state}; the result is not ready")
        if digest is None:
            raise ApiError(409, "no_result", f"The scan ended {state} with no result")
        raw = (self.root / run_id / "result.json").read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ApiError(500, "result_integrity", "The stored result failed its digest check")
        return json.loads(raw)

    def events(self, run_id, token, after=0, limit=MAX_PAGE):
        limit = max(1, min(limit, MAX_PAGE))
        with self.store.transaction() as session:
            row = self._row(session, run_id, token)
            items = session.scalars(
                select(PrScanEvent)
                .where(PrScanEvent.request_id == row.id, PrScanEvent.id > after)
                .order_by(PrScanEvent.id)
                .limit(limit)
            )
            events = [
                {"id": e.id, "created_at": e.created_at, "kind": e.kind, "data": e.data}
                for e in items
            ]
        return {
            "run_id": run_id,
            "events": events,
            "next_after": events[-1]["id"] if events else after,
        }

    def list(
        self, token, repository=None, number=None, head_sha=None, state=None, cursor=None, limit=50
    ):
        limit = max(1, min(limit, MAX_PAGE))
        query = select(PrScanRequest).order_by(
            PrScanRequest.created_at.desc(), PrScanRequest.id.desc()
        )
        if repository:
            query = query.where(PrScanRequest.repository == repository.lower())
        if number is not None:
            query = query.where(PrScanRequest.number == number)
        if head_sha:
            query = query.where(PrScanRequest.head_sha == head_sha)
        if state:
            query = query.where(PrScanRequest.state == state)
        if cursor:
            created, _, identifier = cursor.partition("|")
            query = query.where(
                (PrScanRequest.created_at < created)
                | ((PrScanRequest.created_at == created) & (PrScanRequest.id < identifier))
            )
        items = []
        with self.store.transaction() as session:
            # Rows the token may not see are skipped; the scan is bounded to a few pages.
            for row in session.scalars(query.limit(limit * 10)):
                if allowed(token, row.repository):
                    items.append(row_view(row))
                    if len(items) == limit:
                        break
        next_cursor = f"{items[-1]['created_at']}|{items[-1]['run_id']}" if items else None
        return {"runs": items, "next_cursor": next_cursor if len(items) == limit else None}

    def candidate(self, run_id, candidate_id, token):
        result = self.result(run_id, token)
        row = next((c for c in result["candidates"] if c["candidate_id"] == candidate_id), None)
        if row is None:
            raise ApiError(404, "not_found", "Candidate not found in this PR scan")
        with self.store.transaction() as session:
            bundles = list(
                session.scalars(
                    select(EvidenceBundle.id).where(EvidenceBundle.candidate_id == candidate_id)
                )
            )
            calls = [
                {
                    "call_id": call.id,
                    "created_at": call.created_at,
                    "state": call.state,
                    "bundle_id": call.bundle_id,
                    "charged_micro_usd": call.charged_micro_usd,
                    "disposition": (call.result or {}).get("disposition"),
                }
                for call in session.scalars(
                    select(TriageCall)
                    .where(TriageCall.bundle_id.in_(bundles))
                    .order_by(TriageCall.created_at, TriageCall.id)
                )
            ]
        latest = calls[-1]["bundle_id"] if calls else (bundles[0] if bundles else None)
        return {
            "run_id": run_id,
            "candidate": row,
            "evidence_bundle": get_bundle(self.store, latest) if latest else None,
            "triage_history": calls,
            "notice": NOTICE,
        }

    def reports(self, run_id, token):
        return {"run_id": run_id, "reports": self.result(run_id, token).get("reports", [])}

    def report(self, run_id, report_id, token, fmt="json"):
        from veriflow.reports import get_report, render_report
        from veriflow.sarif_export import get_sarif

        if fmt not in REPORT_FORMATS:
            raise ApiError(422, "invalid_format", "Unsupported report format", "format")
        result = self.result(run_id, token)
        entry = next((r for r in result.get("reports", []) if r["report_id"] == report_id), None)
        if entry is None:
            raise ApiError(404, "not_found", "Report not found in this PR scan")
        repo_id = result["pull_request"]["repo_id"]
        if fmt == "sarif":
            return get_sarif(self.store, repo_id, entry["attempt_id"])
        report = get_report(self.store, repo_id, report_id=report_id)
        return report if fmt == "json" else render_report(report, fmt)

    # Control

    def cancel(self, run_id, token):
        with self.store.transaction() as session:
            row = self._row(session, run_id, token)
            if row.state in FINAL:
                raise ApiError(409, "already_final", f"The scan already ended {row.state}")
            if row.state == QUEUED:
                row.state, row.finished_at = "cancelled", now()
                self._event(session, row.id, "cancelled", {})
            else:
                row.cancel_requested = True
                self._event(session, row.id, "cancel_requested", {})
            view = row_view(row)
        self._notify()
        return view

    def rescan(self, token, run_id):
        with self.store.transaction() as session:
            source = self._row(session, run_id, token)
            request = dict(source.request)
            row = self._insert(
                session,
                token,
                None,
                source.body_sha256,
                source.dedup_key,
                request,
                {"rescan_of": run_id},
            )
            new_id = row.id
        self.wake.set()
        return self._accepted(new_id, token, 0)

    # Worker

    def _event(self, session, request_id, kind, data):
        session.add(PrScanEvent(request_id=request_id, created_at=now(), kind=kind, data=data))

    def _notify(self):
        with self.finished:
            self.finished.notify_all()

    def _claim(self):
        with self.store.transaction() as session:
            row = session.scalar(
                select(PrScanRequest)
                .where(PrScanRequest.state == QUEUED)
                .order_by(PrScanRequest.created_at, PrScanRequest.id)
                .limit(1)
            )
            if row is None:
                return None
            row.state, row.attempts = RUNNING, row.attempts + 1
            row.started_at = row.started_at or now()
            self._event(session, row.id, "started", {"attempt": row.attempts})
            return row.id, dict(row.request), row.attempts

    def _loop(self):
        while not self.stopping.is_set():
            claimed = self._claim()
            if claimed is None:
                self.wake.wait(1)
                self.wake.clear()
                continue
            self.run_one(*claimed)

    def _request_key(self, repository, number, pull, effective, triage_scope):
        return hashlib.sha256(
            canonical(
                [
                    repository,
                    number,
                    pull["head_sha"],
                    pull["base_sha"],
                    sorted(effective),
                    triage_scope,
                    self.digest,
                ]
            )
        ).hexdigest()

    def _reusable(self, request_key, exclude=None):
        with self.store.transaction() as session:
            row = session.scalar(
                select(PrScanRequest)
                .where(
                    PrScanRequest.request_key == request_key,
                    PrScanRequest.state.in_(REUSABLE),
                    PrScanRequest.result_sha256.is_not(None),
                    PrScanRequest.id != (exclude or ""),
                )
                .order_by(PrScanRequest.finished_at.desc())
                .limit(1)
            )
            return row.id if row else None

    def run_one(self, run_id, request, attempt):
        service = self

        class Hooks(ScanHooks):
            def on_resolved(self, pull):
                key = service._request_key(
                    request["repository"],
                    request["number"],
                    pull,
                    request["effective_cwes"],
                    request["triage_scope"],
                )
                with service.store.transaction() as session:
                    row = session.get(PrScanRequest, run_id)
                    row.head_sha, row.request_key = pull["head_sha"], key
                    service._event(session, run_id, "acquired", {"head_sha": pull["head_sha"]})
                source = service._reusable(key, exclude=run_id)
                if source is None:
                    return None
                raw = (service.root / source / "result.json").read_bytes()
                with service.store.transaction() as session:
                    session.get(PrScanRequest, run_id).reused_from = source
                    service._event(session, run_id, "reused", {"reused_from": source})
                return json.loads(raw)

            def on_run(self, veriflow_run_id):
                with service.store.transaction() as session:
                    session.get(PrScanRequest, run_id).veriflow_run_id = veriflow_run_id

            def check_cancel(self):
                with service.store.transaction() as session:
                    if session.get(PrScanRequest, run_id).cancel_requested:
                        raise ScanCancelled("Cancelled by request")

        output = self.root / run_id
        try:
            result = scan_pull_request(
                self.store,
                request["pr_url"],
                self.config,
                self.options,
                output,
                cwes=request["cwes"],
                cwe_mode=request["cwe_mode"],
                triage_scope=request["triage_scope"],
                client=self.client_factory(self.config.host(request["repository"].split("/")[0])),
                environ=self.environ,
                echo=lambda line: None,
                run_id=run_id,
                resume=output.exists(),
                hooks=Hooks(),
                skip_without_marker=self.settings.discovery_skip_without_marker,
                batch_profiles=self.settings.batch_profiles,
            )
            state = result["state"]
            error = (result.get("failure") or {}).get("error")
            digest = hashlib.sha256((output / "result.json").read_bytes()).hexdigest()
        except Exception as exc:
            state, error, digest = "failed", safe_error(exc), None
        with self.store.transaction() as session:
            row = session.get(PrScanRequest, run_id)
            row.state, row.error, row.result_sha256 = state, (error or None) and error[:500], digest
            row.finished_at = now()
            self._event(session, run_id, "finished", {"state": state})
            wants_comment = bool(request.get("comment")) and digest is not None
            if request.get("comment") and not wants_comment:
                row.comment_state = "skipped_no_result"
            if state == "cancelled":
                wants_comment, row.comment_state = False, "skipped_cancelled"
        if wants_comment:
            self.post_comment(run_id)
        self._notify()

    # Comments

    def post_comment(self, run_id):
        """Create or edit the PR's one VeriFlow comment; a failure never changes the result."""
        from veriflow.pr_comment import body_sha256, publish, render

        with self.store.transaction() as session:
            row = session.get(PrScanRequest, run_id)
            repository, number, created = row.repository, row.number, row.created_at
            digest = row.result_sha256
        raw = (self.root / run_id / "result.json").read_bytes()
        if digest is None or hashlib.sha256(raw).hexdigest() != digest:
            return self._comment_state(run_id, "failed", None, "result_integrity")
        result = json.loads(raw)
        pull_key = f"{repository}#{number}"
        with self.store.transaction() as session:
            record = session.get(PrComment, pull_key)
            if (
                record is not None
                and record.last_run_id != run_id
                and (record.last_run_created_at or "") > created
            ):
                return self._comment_state(run_id, "skipped_newer_run", record.comment_url)
            known = record.comment_id if record else None
        host = self.config.host(repository.split("/")[0])
        body = render(result, run_id)
        error = None
        for attempt in range(1, COMMENT_ATTEMPTS + 1):
            try:
                token = read_token(host, self.environ)
                client = self.client_factory(host)
                action, comment_id, url = publish(
                    client,
                    host,
                    token,
                    self.config.limits,
                    repository,
                    number,
                    body,
                    known,
                )
                break
            except VeriFlowError as exc:
                error = str(exc)
                if "may not write" in error or attempt == COMMENT_ATTEMPTS:
                    return self._comment_state(run_id, "failed", None, error)
                sleep(2 ** (attempt - 1))
        with self.store.transaction() as session:
            record = session.get(PrComment, pull_key)
            if record is None:
                record = PrComment(pull=pull_key, updated_at=now())
                session.add(record)
            record.comment_id, record.comment_url = comment_id, url
            record.last_run_id, record.last_run_created_at = run_id, created
            record.last_head_sha = (result.get("pull_request") or {}).get("head_sha")
            record.body_sha256, record.updated_at = body_sha256(body), now()
        return self._comment_state(run_id, action, url)

    def _comment_state(self, run_id, state, url, error=None):
        with self.store.transaction() as session:
            row = session.get(PrScanRequest, run_id)
            row.comment_state, row.comment_url = state, url
            self._event(
                session,
                run_id,
                f"comment_{state}",
                {"error": error[:300]} if error else ({"url": url} if url else {}),
            )
        return self.comment(run_id, None)

    def comment(self, run_id, token):
        with self.store.transaction() as session:
            row = (
                session.get(PrScanRequest, run_id)
                if token is None
                else self._row(session, run_id, token)
            )
            return {
                "run_id": run_id,
                "requested": bool(row.request.get("comment")),
                "state": row.comment_state or "not_requested",
                "url": row.comment_url,
            }

    def comment_now(self, run_id, token):
        with self.store.transaction() as session:
            row = self._row(session, run_id, token)
            state, repository, digest = row.state, row.repository, row.result_sha256
        if state not in FINAL or state == "cancelled" or digest is None:
            raise ApiError(409, "not_final", f"The scan is {state}; there is no result to post")
        self._may_comment(token, repository.split("/")[0])
        return self.post_comment(run_id)

    def summary(self, run_id, token):
        from veriflow.pr_comment import render

        return render(self.result(run_id, token), run_id)

    def usage(self, token, start=None, end=None):
        """Model use of this token's finished scans, by UTC day of finishing.

        A run that reused a finished result made no call, so it counts as reused with no cost.
        """
        from datetime import date, timedelta

        try:
            last = date.fromisoformat(end) if end else datetime.now(UTC).date()
            first = date.fromisoformat(start) if start else last - timedelta(days=29)
        except ValueError:
            raise ApiError(422, "invalid_date", "Dates use YYYY-MM-DD", "from") from None
        if first > last or (last - first).days > 92:
            raise ApiError(422, "invalid_range", "The range must be 1-93 days", "from")
        keys = (
            "triage_calls",
            "discovery_calls",
            "cache_hits",
            "input_tokens",
            "output_tokens",
            "cached_input_tokens",
            "charged_micro_usd",
        )
        days, unreadable = {}, 0
        with self.store.transaction() as session:
            rows = list(
                session.scalars(
                    select(PrScanRequest).where(
                        PrScanRequest.token_id == token["token_id"],
                        PrScanRequest.finished_at >= first.isoformat(),
                        PrScanRequest.finished_at < (last + timedelta(days=1)).isoformat(),
                    )
                )
            )
            rows = [(r.id, r.finished_at[:10], r.reused_from, r.result_sha256) for r in rows]
        for run_id, day, reused, digest in rows:
            entry = days.setdefault(
                day, {"date": day, "runs": 0, "reused_runs": 0} | dict.fromkeys(keys, 0)
            )
            entry["runs"] += 1
            if reused:
                entry["reused_runs"] += 1
                continue
            if digest is None:
                continue
            try:
                raw = (self.root / run_id / "result.json").read_bytes()
                if hashlib.sha256(raw).hexdigest() != digest:
                    raise ValueError
                llm = json.loads(raw).get("llm") or {}
            except (OSError, ValueError):
                unreadable += 1
                continue
            for key in keys:
                value = llm.get(key, 0)
                entry[key] += value if isinstance(value, int) else 0
        ordered = [days[key] for key in sorted(days)]
        totals = {"runs": 0, "reused_runs": 0} | dict.fromkeys(keys, 0)
        for entry in ordered:
            for key in totals:
                totals[key] += entry[key]
        return {
            "schema_version": "1",
            "token_id": token["token_id"],
            "from": first.isoformat(),
            "to": last.isoformat(),
            "days": ordered,
            "totals": totals,
            "unreadable_results": unreadable,
            "scope": "Charges recorded by VeriFlow from provider usage; not a provider invoice",
        }

    # Operator views

    def config_view(self):
        options = self.options
        return {
            "schema_version": "1",
            "default_cwes": self.config.default_cwes,
            "hosts": [
                {"web_host": h.web_host, "api_host": h.api_host, "archive_hosts": list(h.archives)}
                for h in self.config.hosts
            ],
            "limits": self.config.limits.model_dump(),
            "cwe_modes": ["add", "replace"],
            "triage_scopes": ["relevant", "all"],
            "advisory_model": {"provider": options.config.provider, "model": options.config.model},
            "llm_discovery": (
                {
                    "provider": options.discovery.config.provider,
                    "model": options.discovery.config.model,
                }
                if options.discovery
                else None
            ),
            "budget_micro_usd_per_scan": self.settings.budget_micro_usd,
            "max_requests_per_scan": self.settings.max_requests,
            "max_wait_seconds": self.settings.max_wait_seconds,
            "max_queue_depth": self.settings.max_queue_depth,
        }

    def ready(self):
        checks = {
            "schema": self.store.database.is_file(),
            "joern_home": self.options.joern_home.is_dir(),
            "worker": self.worker is not None and self.worker.is_alive(),
        }
        for host in self.config.hosts:
            try:
                read_token(host, self.environ)
                checks[f"token:{host.web_host}"] = True
            except VeriFlowError:
                checks[f"token:{host.web_host}"] = False
        return {
            "ready": all(checks.values()),
            "checks": checks,
            "scope": "Token presence and format only; GitHub has not been asked to accept it",
        }


def row_view(row):
    return {
        "run_id": row.id,
        "state": row.state,
        "repository": row.repository,
        "number": row.number,
        "pr_url": row.pr_url,
        "head_sha": row.head_sha,
        "request": row.request,
        "attempts": row.attempts,
        "cancel_requested": row.cancel_requested,
        "reused_from": row.reused_from,
        "veriflow_run_id": row.veriflow_run_id,
        "comment_state": row.comment_state or "not_requested",
        "comment_url": row.comment_url,
        "error": row.error,
        "created_at": row.created_at,
        "started_at": row.started_at,
        "finished_at": row.finished_at,
    }


def last_step(directory):
    """The last finished step from the scan's step log, or None."""
    path = directory / "steps.log"
    if not path.is_file():
        return None
    last = None
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if event.get("status") != "started":
                last = {k: event.get(k) for k in ("step", "status", "duration_seconds")}
    return last
