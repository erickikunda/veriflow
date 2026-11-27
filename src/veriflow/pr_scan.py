"""One GitHub pull request from acquisition to a candidate result; never a verdict."""

import hashlib
import json
import time
from collections import Counter
from pathlib import Path, PurePosixPath

from sqlalchemy import select

from veriflow import joern_profiles, pr_scan_cwes
from veriflow.artifacts import ArtifactStore
from veriflow.bundles import pinned_sarif
from veriflow.csv_pipeline import (
    PipelineLog,
    ProviderBreaker,
    TriageStage,
    attempt_state,
    discovery_key,
    export,
    preflight,
    safe_error,
)
from veriflow.domain import VeriFlowError
from veriflow.github_pr import (
    acquire_pull,
    client_for,
    parse_pr_url,
    read_pull_request,
    resolve_pull,
)
from veriflow.indexing import verified_source
from veriflow.intake import process, submit
from veriflow.joern_selection import EXTENSIONS
from veriflow.llm_discovery import DISCOVERY_SUFFIXES, run_diff_discovery
from veriflow.persistence import (
    Candidate,
    EvidenceBundle,
    ScanAttempt,
    TriageCall,
    exclusive_worker,
)
from veriflow.pr_scan_config import read_token
from veriflow.sarif import fingerprint as sarif_fingerprint
from veriflow.sarif import indexed
from veriflow.triage import set_budget

SCHEMA_VERSION = "pr-scan-result-1"
TRIAGE_SCOPES = ("relevant", "all")
RELEVANT = {"in_diff", "touches_diff"}
NOTICE = (
    "Candidates and unverified model output; not a security verdict. Zero candidates does not "
    "mean that the change is safe."
)
LIMITATIONS = [
    "Full head snapshot scanned for the planned languages; flows are bounded by each profile",
    "Relevance compares flow locations with GitHub's changed head lines only",
    "A candidate outside the diff is listed but not triaged unless triage_scope is all",
    "Model assessments and confidence are unverified model output",
]


def changed_languages(pull):
    """Languages of changed head files; removed files have no head source to scan."""
    found = set()
    for item in pull["files"]:
        if item["status"] == "removed":
            continue
        language = EXTENSIONS.get(PurePosixPath(item["path"]).suffix.lower())
        if language is not None:
            found.add(language)
    return sorted(found)


def plan_profiles(support, store=None):
    """(language, profile) pairs whose CWE scope meets a supported CWE, in catalog order."""
    wanted = {
        (row["language"], route["profile"])
        for row in support["support"]
        if row["cwe"] in support["supported_cwes"]
        for route in row["profiles"]
    }
    return [
        (binding.language, binding.profile)
        for binding in joern_profiles.catalog(store).bindings
        if (binding.language, binding.name) in wanted
    ]


DISCOVERY_ONLY = "llm_discovery_only"
TIMING_STAGES = (
    ("acquire", ("acquire",)),
    ("import", ("import",)),
    ("scan", ("scan ", "batch ")),
    ("llm_discovery", ("llm-discovery ",)),
    ("triage", ("triage ",)),
    ("export", ("export ",)),
)


def timing(steps):
    """Seconds by stage from the step log; scan and triage sum their profiles."""
    totals = dict.fromkeys([name for name, _ in TIMING_STAGES], 0.0)
    for step in steps:
        for name, prefixes in TIMING_STAGES:
            if step["step"] == prefixes[0] or step["step"].startswith(prefixes):
                totals[name] += step.get("duration_seconds") or 0.0
    return {name: round(value, 3) for name, value in totals.items()}


def reusable(store, previous, language, binding, options):
    """True when scan_one would reuse the previous attempt of this profile."""
    from veriflow.csv_pipeline import USABLE, attempt_state

    prior = previous.get((language, binding.name))
    if prior is None:
        return False
    status, count, digest = attempt_state(store, prior, with_digest=True)
    return (
        status in USABLE
        and digest == binding.query_sha256
        and not (count == 0 and options.rescan_empty)
    )


def scan_planned(store, run_id, plan, options, log, entries, batch=True):
    """Scan the plan; for each language, the first profile builds the shared CPG, then one
    Joern JVM runs the queries of the other batchable profiles against it.

    Each profile keeps its own attempt and report. A batch failure, or a query that wrote
    nothing, leaves that profile to its own analyze run.
    """
    from veriflow import joern_batch
    from veriflow.csv_pipeline import USABLE, prior_attempts, scan_one

    previous = prior_attempts(store, run_id)
    groups = {}
    for language, profile in plan:
        groups.setdefault(language, []).append(profile)
    for language, profiles in groups.items():
        bindings = {p: joern_profiles.binding(language, p, store) for p in profiles}
        first = scan_one(store, run_id, language, profiles[0], options, log, entries, previous)
        candidates = [
            p
            for p in profiles[1:]
            if joern_batch.batchable(bindings[p])
            and not reusable(store, previous, language, bindings[p], options)
        ]
        outputs = {}
        if (
            batch
            and options.share_cpg
            and len(candidates) >= 2
            and first.get("attempt_id")
            and first.get("analysis_status") in USABLE
        ):
            with store.transaction() as session:
                prepared = session.get(ScanAttempt, first["attempt_id"]).report.get(
                    "prepared_input", {}
                )
            shared = prepared.get("shared_cpg") or {}
            if shared.get("cpg_sha256"):
                with log.step(f"batch {language}", profiles=len(candidates)) as record:
                    try:
                        outputs, info = joern_batch.run_batch(
                            store,
                            options.joern_home,
                            prepared["path"],
                            shared["cpg_sha256"],
                            [bindings[p] for p in candidates],
                            options.query_timeout,
                            options.joern_heap_mb,
                        )
                        record.update(state=info["state"], fell_back=info.get("fell_back", []))
                    except VeriFlowError as exc:
                        record.update(status="failed", error=safe_error(exc))
        for profile in profiles[1:]:
            scan_one(
                store,
                run_id,
                language,
                profile,
                options,
                log,
                entries,
                previous,
                outputs.get(bindings[profile].name),
            )


LLM_ROUTES = {"deterministic_and_llm", "llm_only"}


def discovery_targets(support):
    """Language -> supported CWEs that LLM discovery accepts for it."""
    targets = {}
    for row in support["support"]:
        if (
            row["cwe"] in support["supported_cwes"]
            and row["status"] in LLM_ROUTES
            and row["language"] in DISCOVERY_SUFFIXES
        ):
            targets.setdefault(row["language"], []).append(row["cwe"])
    return targets


def discovery_only_attempt(store, run_id, language):
    """A scan attempt with no deterministic scan, so LLM candidates of a language that has no
    planned profile have an attempt to belong to. It claims no coverage."""
    from uuid import uuid4

    from veriflow.persistence import Run

    with exclusive_worker(store.root), store.transaction() as session:
        run = session.get(Run, run_id)
        attempt_id = str(uuid4())
        session.add(
            ScanAttempt(
                id=attempt_id,
                run_id=run_id,
                created_at=time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),
                report={
                    "schema_version": "1",
                    "repo_id": run.repo_id,
                    "run_id": run_id,
                    "attempt_id": attempt_id,
                    "snapshot_id": run.snapshot_id,
                    "language": language,
                    "status": "completed",
                    "scanner": {"engine_id": DISCOVERY_ONLY},
                    "discovery_profile": "llm-only",
                    "cwe_scope": [],
                    "candidate_count": 0,
                    "execution_complete": False,
                    "coverage_verified": False,
                    "security_verdict": "not_adjudicated",
                    "limitations": [
                        "No deterministic scan ran for this language",
                        "Candidates come from LLM discovery over changed hunks only",
                    ],
                },
            )
        )
    return attempt_id


def discover_diff(store, run_id, pull, targets, entries, options, log, passes, breaker, skip=True):
    """One diff-hunk discovery pass per language, attached to its first usable attempt."""
    from veriflow.csv_pipeline import discovery_digest
    from veriflow.pipeline import discovery_anchor
    from veriflow.pr_scan_cwes import markers

    digest = discovery_digest(options)
    for language, cwes in sorted(targets.items()):
        anchor = discovery_anchor(entries, language)
        if anchor is None:
            anchor = {
                "language": language,
                "discovery_profile": "llm-only",
                "review_policy": None,
                "attempt_id": discovery_only_attempt(store, run_id, language),
                "status": "scanned",
                "action": "discovery_only",
                "analysis_status": "completed",
                "candidate_count": 0,
            }
            entries.append(anchor)
        if breaker.tripped:
            passes.append({"language": language, "state": breaker.reason})
            continue
        changes = [
            item
            for item in pull["files"]
            if PurePosixPath(item["path"]).suffix.lower() in DISCOVERY_SUFFIXES[language]
        ]
        identity = hashlib.sha256(json.dumps([digest, sorted(cwes)]).encode()).hexdigest()[:16]
        with log.step(f"llm-discovery {language}", attempt_id=anchor["attempt_id"]) as record:
            key = discovery_key(store, f"pr-discovery:{anchor['attempt_id']}:{identity}")
            try:
                result = run_diff_discovery(
                    store,
                    anchor["attempt_id"],
                    replace_key(options.discovery, key),
                    changes,
                    cwes,
                    markers(cwes),
                    skip,
                )
            except Exception as exc:
                record.update(status="failed", error=safe_error(exc))
                passes.append({"language": language, "state": "failed", "reason": safe_error(exc)})
                continue
            if result.get("provider_invocations"):
                breaker.record(result["state"])
            _, anchor["candidate_count"] = attempt_state(store, anchor["attempt_id"])
            record.update(state=result["state"], selection=result.get("selection"))
            if result["state"] not in {"completed", "skipped_no_marker"}:
                record["status"] = "failed"
        passes.append(
            {
                "language": language,
                "attempt_id": anchor["attempt_id"],
                "target_cwes": cwes,
                "state": result["state"],
                "candidate_rows_created": result.get("candidate_rows_created", 0),
                "off_target_proposals": result.get("off_target_proposals", 0),
                "live_model_calls": result.get("live_model_calls", 0),
                "selection": result.get("selection"),
            }
        )


def replace_key(discovery, key):
    from dataclasses import replace

    return replace(discovery, request_key=key)


def discovery_languages(support):
    """Languages with at least one supported CWE that LLM discovery accepts."""
    return sorted(discovery_targets(support))


class ChangeIndex:
    """Changed head lines per path; a file with no parsed patch counts as changed throughout."""

    def __init__(self, pull):
        self.files = {}
        for item in pull["files"]:
            if item["status"] == "removed":
                continue
            ranges = item.get("ranges")
            if item.get("patch_state") != "parsed" or ranges is None:
                self.files[item["path"]] = None
                continue
            lines = set()
            for start, end in ranges["added"] + ranges["deleted_before"]:
                lines.update(range(start, end + 1))
            self.files[item["path"]] = lines

    def relevance(self, locations):
        touched = False
        for location in locations:
            if location["path"] not in self.files:
                continue
            touched = True
            lines = self.files[location["path"]]
            span = range(location["line"], location.get("end_line", location["line"]) + 1)
            if lines is not None and any(line in lines for line in span):
                return "in_diff"
        return "touches_diff" if touched else "outside_diff"


def line_text(tree, path, line, cache):
    """Whitespace-collapsed text of one snapshot line; the key never depends on line numbers."""
    if path not in cache:
        try:
            cache[path] = (tree / path).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            cache[path] = []
    lines = cache[path]
    return " ".join(lines[line - 1].split()) if 1 <= line <= len(lines) else ""


def location_key(cwe, source, sink, tree, cache):
    """sha256 of CWE, source and sink path and line text; no line number and no snapshot."""
    parts = [cwe]
    for location in (source, sink):
        parts += (
            [location["path"], line_text(tree, location["path"], location["line"], cache)]
            if location
            else [None, None]
        )
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


def flow_locations(store, attempt, snapshot_id):
    """Fingerprint -> ordered (path, line) flow steps from the attempt's pinned SARIF."""
    flows = {}
    document = json.loads(pinned_sarif(store, attempt))
    for run in document["runs"]:
        driver = run["tool"]["driver"]
        for result in run.get("results", []):
            rule = result.get("ruleId") or indexed(driver["rules"], result["ruleIndex"])["id"]
            steps = []
            for flow in result.get("codeFlows", []):
                for thread in flow.get("threadFlows", []):
                    for item in thread.get("locations", []):
                        physical = item.get("location", {}).get("physicalLocation", {})
                        uri = physical.get("artifactLocation", {}).get("uri")
                        line = physical.get("region", {}).get("startLine")
                        if isinstance(uri, str) and type(line) is int:
                            steps.append({"path": uri, "line": line, "end_line": line})
            flows[sarif_fingerprint(snapshot_id, driver, rule, result)] = steps
    return flows


def collect_candidates(store, entries, change, manifest, tree, effective):
    """One row per stored candidate with origin, CWE, locations, relevance and keys."""
    rows, cache = [], {}
    with store.transaction() as session:
        attempts = {
            entry["attempt_id"]: session.get(ScanAttempt, entry["attempt_id"])
            for entry in entries
            if entry.get("attempt_id")
        }
        stored = {
            attempt_id: list(
                session.scalars(
                    select(Candidate)
                    .where(Candidate.attempt_id == attempt_id)
                    .order_by(Candidate.fingerprint)
                )
            )
            for attempt_id in attempts
        }
    for entry in entries:
        attempt = attempts.get(entry.get("attempt_id"))
        if attempt is None:
            continue
        engine = (attempt.report.get("scanner") or {}).get("engine_id")
        flows = (
            {} if engine == DISCOVERY_ONLY else flow_locations(store, attempt, manifest.snapshot_id)
        )
        scope = attempt.report.get("cwe_scope") or []
        for candidate in stored[attempt.id]:
            evidence = candidate.evidence
            primary = evidence.get("evidence")
            if evidence.get("origin") == "llm_discovery":
                origin, cwe = "llm_discovery", evidence.get("cwe")
                locations = [
                    {"path": item["path"], "line": item["line"], "end_line": item["end_line"]}
                    for item in evidence["llm_discovery"].get("locations", [])
                ]
                source = None
            else:
                origin = "joern"
                cwe = scope[0] if len(scope) == 1 else None
                locations = flows.get(candidate.fingerprint) or []
                source = locations[0] if locations else None
            if primary and not locations:
                locations = [primary]
            sink = (
                {"path": primary["path"], "line": primary["line"]}
                if primary
                else (locations[-1] if locations else None)
            )
            rows.append(
                {
                    "candidate_id": candidate.id,
                    "attempt_id": attempt.id,
                    "fingerprint": candidate.fingerprint,
                    "origin": origin,
                    "rule_id": evidence.get("rule_id"),
                    "language": entry["language"],
                    "discovery_profile": entry["discovery_profile"],
                    "cwe": cwe,
                    "cwe_in_effective_set": cwe in effective,
                    "message": evidence.get("message"),
                    "path": sink["path"] if sink else None,
                    "line": sink["line"] if sink else None,
                    "relevance": change.relevance(locations),
                    "locations": locations,
                    "location_key": location_key(cwe, source, sink, tree, cache) if sink else None,
                    "sink_key": location_key(cwe, None, sink, tree, cache) if sink else None,
                    "duplicates": [],
                }
            )
    return rows


def deduplicate(rows):
    """Merge rows with one location key, and LLM rows on a Joern sink; Joern rows lead."""
    leaders, by_key, by_sink = [], {}, {}
    for row in sorted(rows, key=lambda r: (r["origin"] != "joern", r["fingerprint"])):
        leader = None
        if row["location_key"] is not None:
            leader = by_key.get(row["location_key"])
            if leader is None and row["origin"] == "llm_discovery":
                leader = by_sink.get(row["sink_key"])
        if leader is not None:
            leader["duplicates"].append(
                {k: row[k] for k in ("candidate_id", "fingerprint", "origin", "rule_id")}
            )
            row["duplicate_of"] = leader["candidate_id"]
            continue
        leaders.append(row)
        if row["location_key"] is not None:
            by_key[row["location_key"]] = row
            if row["origin"] == "joern":
                by_sink.setdefault(row["sink_key"], row)
    return leaders, [row for row in rows if "duplicate_of" in row]


def triage_plan(leaders, supported, triage_scope):
    """Fingerprints to triage for each attempt, and a reason for each row left out."""
    selected = {}
    for row in leaders:
        if row["cwe"] is not None and row["cwe"] not in supported:
            row["skip_reason"] = "outside_effective_cwes"
        elif triage_scope == "relevant" and row["relevance"] not in RELEVANT:
            row["skip_reason"] = "outside_diff"
        else:
            selected.setdefault(row["attempt_id"], set()).add(row["fingerprint"])
    return selected


def latest_calls(store, candidate_ids):
    with store.transaction() as session:
        calls = session.execute(
            select(EvidenceBundle.candidate_id, TriageCall)
            .join(EvidenceBundle, TriageCall.bundle_id == EvidenceBundle.id)
            .where(EvidenceBundle.candidate_id.in_(candidate_ids))
            .order_by(TriageCall.created_at, TriageCall.id)
        ).all()
        latest = {}
        for candidate_id, call in calls:
            latest[candidate_id] = {
                "call_id": call.id,
                "state": call.state,
                "charged_micro_usd": call.charged_micro_usd,
                "result": dict(call.result or {}),
            }
    return latest


def triage_view(row, call):
    if "skip_reason" in row:
        return {"state": "not_requested", "reason": row["skip_reason"]}
    if call is None:
        return {"state": "not_reached", "reason": "triage_stopped_or_failed"}
    result = call["result"]
    decision = result.get("decision") or {}
    gate = result.get("evidence_gate") or {}
    return {
        "state": call["state"],
        "source": result.get("source", "model"),
        **({"cached_from": result["cached_from"]} if result.get("cached_from") else {}),
        "disposition": result.get("disposition", "abstain"),
        "model_assessment_unverified": decision.get("verdict"),
        "model_confidence_unverified": decision.get("confidence") or "not_reported",
        "explanation_unverified": decision.get("rationale"),
        "counterevidence_unverified": decision.get("counterevidence"),
        "evidence_ids": decision.get("evidence_ids", []),
        "gate": {"status": gate.get("status"), "passed": gate.get("passed")},
        "review_policy": result.get("review_policy"),
        "usage": result.get("usage"),
        "charged_micro_usd": call["charged_micro_usd"],
        "call_id": call["call_id"],
    }


def import_acquisition(store, directory, log):
    """Admit the acquisition output through intake; one key per acquisition receipt."""
    with log.step("import") as record:
        # The same receipt in the same directory resumes; another directory is another import.
        identity = (directory / "acquisition.json").read_bytes() + b"\0" + str(directory).encode()
        key = f"pr-scan:{hashlib.sha256(identity).hexdigest()[:48]}"
        import_id = submit(store, directory / "input.csv", directory, key)
        with exclusive_worker(store.root):
            item = process(store, ArtifactStore(store.root), import_id, max_items=1)["items"][0]
        record.update(import_id=import_id, run_id=item["run_id"])
        if item["state"] != "snapshotted" or not item["run_id"]:
            raise VeriFlowError("Intake did not produce a snapshot for the pull request")
        return item["run_id"]


def stage_view(steps):
    return [
        {
            "name": step["step"],
            "state": step["status"],
            "seconds": step.get("duration_seconds"),
            **({"reason": step["reason"]} if step.get("reason") else {}),
            **({"error": step["error"]} if step.get("error") else {}),
        }
        for step in steps
    ]


def coverage_gaps(pull, receipt, support, entries, passes, discovery_wanted):
    gaps = []
    if not pull["file_list_complete"]:
        gaps.append({"kind": "changed_file_list_incomplete", "truncated": pull["truncated"]})
    for item in receipt.get("omissions", []):
        gaps.append({"kind": "file_omitted", "path": item["path"], "reason": item["reason"]})
    if receipt.get("omitted_files", 0) > len(receipt.get("omissions", [])):
        gaps.append(
            {
                "kind": "file_omitted_unlisted",
                "count": receipt["omitted_files"] - len(receipt["omissions"]),
            }
        )
    for item in pull["files"]:
        if item["status"] != "removed" and item.get("patch_state") != "parsed":
            gaps.append(
                {"kind": "patch_not_parsed", "path": item["path"], "state": item["patch_state"]}
            )
    for cwe in support["unsupported_cwes"]:
        gaps.append({"kind": "unsupported_cwe", "cwe": cwe})
    for row in support["support"]:
        if row["status"] == "unsupported" and row["cwe"] not in support["unsupported_cwes"]:
            gaps.append(
                {
                    "kind": "cwe_unsupported_for_language",
                    "cwe": row["cwe"],
                    "language": row["language"],
                }
            )
    for entry in entries:
        if entry.get("status") != "scanned":
            gaps.append(
                {
                    "kind": "profile_not_scanned",
                    "language": entry["language"],
                    "profile": entry["discovery_profile"],
                    "status": entry.get("status"),
                }
            )
        triage = entry.get("triage") or {}
        if triage.get("status") in {"stopped", "failed", "not_started"}:
            gaps.append(
                {
                    "kind": "triage_incomplete",
                    "language": entry["language"],
                    "profile": entry["discovery_profile"],
                    "status": triage["status"],
                    "reason": triage.get("reason") or triage.get("error"),
                }
            )
    done = {item["language"]: item for item in passes}
    for language in discovery_wanted:
        item = done.get(language)
        if item is None or item.get("state") != "completed":
            gaps.append(
                {
                    "kind": "llm_discovery_not_completed",
                    "language": language,
                    "state": item.get("state") if item else "not_run",
                }
            )
    return gaps


def run_state(support, gaps, failure):
    if failure is not None:
        return "failed"
    if support["languages"] and not support["supported_cwes"]:
        return "no_supported_cwe"
    return "completed_with_gaps" if gaps else "completed"


class ScanCancelled(VeriFlowError):
    """Raised by a cancel check between steps; calls already in flight are still recorded."""


class ScanHooks:
    """Callbacks for a caller that tracks the scan; every default does nothing."""

    def on_resolved(self, pull):
        """Return a finished result to reuse in place of a new scan, or None.

        It runs after the PR metadata is read and before the archive is downloaded.
        """
        return None

    def on_run(self, veriflow_run_id):
        pass

    def check_cancel(self):
        pass


def existing_acquisition(output):
    """The receipt and PR metadata of a finished acquisition here, or None.

    A failed acquisition is moved aside, so the next one starts in an empty directory.
    """
    directory = output / "acquisition"
    if not directory.exists():
        return None
    try:
        receipt = json.loads((directory / "acquisition.json").read_text())
        if receipt.get("state") == "acquired":
            return receipt, read_pull_request(directory, receipt)
    except (OSError, ValueError):
        pass
    number = 1
    while (output / f"acquisition-failed-{number}").exists():
        number += 1
    directory.rename(output / f"acquisition-failed-{number}")
    return None


def scan_pull_request(
    store,
    pr_url,
    config,
    options,
    output,
    *,
    cwes=None,
    cwe_mode="add",
    triage_scope="relevant",
    client=None,
    environ=None,
    echo=None,
    run_id=None,
    resume=False,
    hooks=None,
    skip_without_marker=True,
    batch_profiles=True,
):
    """Acquire, import, scan, discover and triage one pull request; write result.json.

    The CWE set is resolved before any network call. The output directory must not exist,
    unless resume is set: then a finished acquisition, import, scan attempts and recorded
    model calls in it are reused, so a restarted scan is not charged twice.
    """
    hooks = hooks or ScanHooks()
    if triage_scope not in TRIAGE_SCOPES:
        raise VeriFlowError("triage_scope must be relevant or all")
    resolved = pr_scan_cwes.resolve(config.default_cwes, cwes, cwe_mode)
    host = config.host(parse_pr_url(pr_url, config).host)
    for label, model in [("advisory", options.config)] + (
        [("LLM discovery", options.discovery.config)] if options.discovery else []
    ):
        if host.classification not in model.allowed_classifications:
            raise VeriFlowError(
                f"The host classification is not allowed by the {label} config; "
                "add it to allowed_classifications"
            )
    preflight(options)
    output = Path(output).absolute()
    try:
        output.mkdir(parents=True, mode=0o700)
    except FileExistsError:
        if not resume:
            raise VeriFlowError("PR scan output already exists; choose a new directory") from None
    log = PipelineLog(output, echo)
    log.begin_repo("pr-scan", output)
    breaker = ProviderBreaker()
    started = time.monotonic()
    result = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "veriflow_run_id": None,
        "state": "failed",
        "pull_request": None,
        "cwes": {**resolved, "unsupported": [], "support": []},
        "scope": {"mode": "full", "triage_scope": triage_scope},
        "stages": [],
        "candidates": [],
        "llm": {},
        "coverage_gaps": [],
        "limitations": LIMITATIONS,
        "reports": [],
        "security_verdict": "not_adjudicated",
        "notice": NOTICE,
    }
    failure, entries, passes, discovery_wanted, pull, receipt = None, [], [], [], None, {}
    cancelled = False
    support = {"languages": [], "support": [], "unsupported_cwes": [], "supported_cwes": []}
    try:
        with log.step("acquire") as record:
            found = existing_acquisition(output) if resume else None
            if found is None:
                ref = parse_pr_url(pr_url, config)
                client = client or client_for(host)
                resolved_pull = resolve_pull(
                    ref, host, read_token(host, environ), client, config.limits
                )
                reused = hooks.on_resolved(resolved_pull)
                if reused is not None:
                    record.update(action="reused_result", head_sha=resolved_pull["head_sha"])
                else:
                    receipt = acquire_pull(
                        pr_url,
                        config,
                        output / "acquisition",
                        client=client,
                        environ=environ,
                        pull=resolved_pull,
                    )
                    pull = read_pull_request(output / "acquisition", receipt)
            else:
                (receipt, pull), record["action"] = found, "reused"
                reused = hooks.on_resolved(pull)
            if reused is None:
                record.update(head_sha=receipt["head_sha"], changed_files=len(pull["files"]))
        if reused is not None:
            log.write(step="reuse", status="completed", reused_from=reused["run_id"])
            result = {
                **reused,
                "run_id": run_id or reused["run_id"],
                "reused_from": reused["run_id"],
            }
            (output / "result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
            log.end_repo()
            return result
        result["pull_request"] = {
            "url": pull["url"],
            "repository": pull["repository"],
            "number": pull["number"],
            "base_sha": pull["base_sha"],
            "head_sha": pull["head_sha"],
            "head_repository": pull["head_repo"],
            "state": pull["state"],
            "draft": pull["draft"],
            "changed_files": len(pull["files"]),
            "file_list_complete": pull["file_list_complete"],
            "repo_id": receipt["repo_id"],
        }
        hooks.check_cancel()
        veriflow_run_id = import_acquisition(store, output / "acquisition", log)
        hooks.on_run(veriflow_run_id)
        result["veriflow_run_id"] = veriflow_run_id
        result["run_id"] = run_id or veriflow_run_id
        with log.step("plan", run_id=veriflow_run_id) as record:
            languages = changed_languages(pull)
            support = pr_scan_cwes.support(resolved["effective"], languages, store)
            plan = plan_profiles(support, store)
            discovery_wanted = discovery_languages(support) if options.discovery else []
            result["cwes"].update(
                unsupported=support["unsupported_cwes"],
                supported=support["supported_cwes"],
                support=support["support"],
            )
            result["scope"]["languages"] = languages
            record.update(languages=languages, profiles=len(plan))
        if not options.unmetered:
            with log.step("budget", run_id=veriflow_run_id):
                set_budget(store, veriflow_run_id, options.budget_micro_usd, options.max_requests)
        scan_planned(store, veriflow_run_id, plan, options, log, entries, batch_profiles)
        hooks.check_cancel()
        if discovery_wanted:
            discover_diff(
                store,
                veriflow_run_id,
                pull,
                discovery_targets(support),
                entries,
                options,
                log,
                passes,
                breaker,
                skip_without_marker,
            )
        hooks.check_cancel()
        _, manifest, tree = verified_source(store, veriflow_run_id)
        with log.step("label", run_id=veriflow_run_id) as record:
            rows = collect_candidates(
                store, entries, ChangeIndex(pull), manifest, tree, set(resolved["effective"])
            )
            leaders, duplicates = deduplicate(rows)
            selected = triage_plan(leaders, set(support["supported_cwes"]), triage_scope)
            record.update(
                candidates=len(rows),
                duplicates=len(duplicates),
                selected=sum(len(v) for v in selected.values()),
            )
        with TriageStage(store, veriflow_run_id, options, log, breaker) as stage:
            for entry in entries:
                if entry.get("attempt_id"):
                    stage.add(entry, only=selected.get(entry["attempt_id"], set()))
            triage_totals = stage.result()
        calls = latest_calls(store, [row["candidate_id"] for row in leaders])
        for row in leaders:
            row["triage"] = triage_view(row, calls.get(row["candidate_id"]))
        for row in duplicates:
            row["triage"] = {"state": "duplicate", "duplicate_of": row["duplicate_of"]}
        result["candidates"] = sorted(
            [{k: v for k, v in row.items() if k not in {"skip_reason"}} for row in rows],
            key=lambda r: (
                r["relevance"] != "in_diff",
                r["relevance"] != "touches_diff",
                r["path"] or "",
                r["line"] or 0,
                r["fingerprint"],
            ),
        )
        charged = sum(c["charged_micro_usd"] for c in calls.values())
        usage = Counter()
        for call in calls.values():
            usage.update(call["result"].get("usage") or {})
        from sqlalchemy import func as sql_func

        from veriflow.persistence import DiscoveryCall

        with store.transaction() as session:
            discovery_charged = session.scalar(
                select(sql_func.coalesce(sql_func.sum(DiscoveryCall.charged_micro_usd), 0)).where(
                    DiscoveryCall.run_id == veriflow_run_id
                )
            )
        result["llm"] = {
            "discovery_calls": sum(item.get("live_model_calls", 0) for item in passes),
            "discovery": passes,
            "triage_calls": triage_totals["provider_calls"],
            "triage_states": triage_totals["states"],
            "triage_stopped": triage_totals["stopped"],
            "cache_hits": sum(1 for c in calls.values() if c["result"].get("source") == "cache"),
            "input_tokens": usage.get("input_tokens", 0),
            "output_tokens": usage.get("output_tokens", 0),
            "cached_input_tokens": usage.get("cached_input_tokens", 0),
            "triage_charged_micro_usd": charged,
            "discovery_charged_micro_usd": discovery_charged,
            "charged_micro_usd": charged + discovery_charged,
        }
        (output / "reports").mkdir(exist_ok=True)
        export(
            store,
            receipt["repo_id"],
            veriflow_run_id,
            entries,
            output / "reports",
            bool(passes),
            log,
        )
        result["reports"] = [
            {
                "language": entry["language"],
                "discovery_profile": entry["discovery_profile"],
                "attempt_id": entry.get("attempt_id"),
                "report_id": entry.get("report_id"),
            }
            for entry in entries
            if entry.get("report_id")
        ]
    except ScanCancelled:
        cancelled = True
    except Exception as exc:
        failure = {"step": log.steps[-1]["step"] if log.steps else None, "error": safe_error(exc)}
        result["failure"] = failure
    if pull is not None:
        result["coverage_gaps"] = coverage_gaps(
            pull, receipt, support, entries, passes, discovery_wanted
        )
    result["profiles"] = [
        {
            k: entry.get(k)
            for k in (
                "language",
                "discovery_profile",
                "status",
                "action",
                "attempt_id",
                "candidate_count",
                "review_policy",
            )
        }
        for entry in entries
    ]
    result["state"] = (
        "cancelled" if cancelled else run_state(support, result["coverage_gaps"], failure)
    )
    result["stages"] = stage_view(log.steps)
    result["timing"] = timing(log.steps)
    result["duration_seconds"] = round(time.monotonic() - started, 3)
    (output / "result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    log.end_repo()
    return result
