"""Wall-clock totals by pipeline stage from recorded steps; elapsed time is not coverage."""

import json
from collections import defaultdict


def stage_of(step):
    """The first word of a step name, such as "scan" for "scan java/default"."""
    return (step or "").split(" ", 1)[0] or "unknown"


def by_stage(steps):
    """Seconds and step count per stage, slowest stage first."""
    totals = defaultdict(lambda: {"steps": 0, "seconds": 0.0})
    for step in steps:
        if step.get("duration_seconds") is None:
            continue
        total = totals[stage_of(step.get("step"))]
        total["steps"] += 1
        total["seconds"] += step["duration_seconds"]
    return _ordered(totals)


def _ordered(totals):
    return {
        stage: {"steps": total["steps"], "seconds": round(total["seconds"], 3)}
        for stage, total in sorted(totals.items(), key=lambda item: -item[1]["seconds"])
    }


def merge(stage_totals):
    """Add several by_stage results into one, slowest stage first."""
    merged = defaultdict(lambda: {"steps": 0, "seconds": 0.0})
    for totals in stage_totals:
        for stage, total in (totals or {}).items():
            merged[stage]["steps"] += total["steps"]
            merged[stage]["seconds"] += total["seconds"]
    return _ordered(merged)


def finished_step(event):
    """A finished step record with a string name and a non-negative number of seconds."""
    seconds = event.get("duration_seconds") if isinstance(event, dict) else None
    return (
        isinstance(event.get("step"), str)
        and type(seconds) in (int, float)
        and seconds >= 0
        and (event.get("repo_id") is None or isinstance(event["repo_id"], str))
    )


def from_log(lines):
    """Per-repository, run-level and whole-run stage totals from pipeline.log lines.

    Only finished steps carry duration_seconds; started and retry events are ignored. A line
    that is not JSON, or a finished step with wrong types, is counted, not raised, so a
    truncated log from a killed pod still reads. Unlike the summaries, the totals include the
    run-level steps (such as "initialize") and each repository's "summary" step.
    """
    steps, run_steps, malformed = defaultdict(list), [], 0
    for line in lines:
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except ValueError:
            malformed += 1
            continue
        if not isinstance(event, dict) or "duration_seconds" not in event:
            continue
        if not finished_step(event):
            malformed += 1
        elif event.get("repo_id") is None:
            run_steps.append(event)
        else:
            steps[event["repo_id"]].append(event)
    repositories = {repo: by_stage(items) for repo, items in steps.items()}
    run_level = by_stage(run_steps)
    return {
        "schema_version": "1",
        "report_kind": "pipeline_timing",
        "total": merge([run_level, *repositories.values()]),
        "run_steps": run_level,
        "repositories": repositories,
        "malformed_lines": malformed,
        "interpretation": "Elapsed wall-clock time only; says nothing about coverage or results",
    }
