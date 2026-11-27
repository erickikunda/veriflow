"""The one VeriFlow pull request comment: a bounded, sanitized Markdown view; never a verdict."""

import hashlib
import html
import json
import re
from collections import Counter
from urllib.parse import quote

from veriflow.domain import VeriFlowError
from veriflow.github_pr import api_headers, failure

MAX_BODY_CHARS = 60_000
MAX_EXPLANATION = 2_000
MAX_COUNTEREVIDENCE = 1_000
MAX_GAPS = 20
MAX_COMMENT_PAGES = 30
NOTICE = (
    "Candidates and unverified model assessments; not a security verdict. "
    "Zero candidates does not mean that the change is safe."
)
STATE_LABELS = {
    "completed": "completed",
    "completed_with_gaps": "completed with coverage gaps",
    "no_supported_cwe": "no supported CWE for the changed languages",
    "failed": "failed",
}
ASSESSMENT_ORDER = {"needs_review": 0, "likely_false_positive": 1, "abstain": 2}
# Mentions, issue references, URLs and commit-like hex become code spans: no notification,
# no link and no image. Code spans cannot hold a backtick, so none of these patterns can.
TOKENS = re.compile(
    r"(?:https?|ftp|file|mailto|javascript|data):[^\s`]*"
    r"|www\.[^\s`]+"
    r"|@[A-Za-z0-9](?:[A-Za-z0-9/_-]*[A-Za-z0-9])?"
    r"|(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#[0-9]+"
    r"|GH-[0-9]+"
    r"|\b[0-9a-fA-F]{7,64}\b",
    re.IGNORECASE,
)
MARKDOWN = re.compile(r"([\\`*_{}\[\]()#+!|~>-])")


def escape_text(value):
    """HTML-escaped and Markdown-escaped text; never a mention, link, image or HTML tag."""
    return MARKDOWN.sub(r"\\\1", html.escape(value, quote=False))


def safe_text(value, limit):
    """Untrusted model or repository text as one bounded, inert Markdown line."""
    if not isinstance(value, str) or not value.strip():
        return "—"
    text = " ".join(value.split())
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    parts, last = [], 0
    for match in TOKENS.finditer(text):
        parts.append(escape_text(text[last : match.start()]))
        parts.append(f"`{match.group(0)}`")
        last = match.end()
    parts.append(escape_text(text[last:]))
    return "".join(parts)


def marker(repository, number):
    return f"<!-- veriflow:pr-scan:{repository}#{number} -->"


def blob_link(repository, head_sha, path, line):
    host, owner, repo = repository.split("/")
    target = f"https://{host}/{owner}/{repo}/blob/{head_sha}/{quote(path)}"
    label = escape_text(f"{path}:{line}" if line else path)
    return f"[{label}]({target}#L{line})" if line else f"[{label}]({target})"


def triaged(candidate):
    return candidate.get("triage", {}).get("source") in {"model", "cache"}


def gate_passed(triage):
    return triage.get("state") == "completed"


def row_cells(candidate, repository, head_sha):
    triage = candidate["triage"]
    if gate_passed(triage):
        assessment = escape_text(triage.get("model_assessment_unverified") or "—")
        confidence = escape_text(triage.get("model_confidence_unverified") or "not_reported")
    else:
        assessment, confidence = "abstained (evidence gate)", "—"
    gate = triage.get("gate") or {}
    return [
        escape_text(candidate.get("cwe") or "unknown"),
        blob_link(repository, head_sha, candidate["path"], candidate.get("line"))
        if candidate.get("path")
        else "—",
        escape_text(candidate["origin"]),
        escape_text(candidate["relevance"]),
        assessment,
        confidence,
        escape_text(str(gate.get("status") or triage.get("state"))),
    ]


def details(candidate):
    triage = candidate["triage"]
    title = escape_text(
        f"{candidate.get('cwe') or 'unknown'} at {candidate.get('path')}:{candidate.get('line')}"
    )
    if not gate_passed(triage):
        return (
            f"<details><summary>{title}</summary>\n\n"
            "The evidence gate did not accept the model's citations, so its text is not shown. "
            "The full result keeps it for an operator.\n\n</details>"
        )
    cited = ", ".join(escape_text(item) for item in triage.get("evidence_ids") or []) or "—"
    return (
        f"<details><summary>{title}</summary>\n\n"
        f"**Model explanation (unverified):** "
        f"{safe_text(triage.get('explanation_unverified'), MAX_EXPLANATION)}\n\n"
        f"**Counterevidence (unverified):** "
        f"{safe_text(triage.get('counterevidence_unverified'), MAX_COUNTEREVIDENCE)}\n\n"
        f"**Cited evidence:** {cited}\n\n</details>"
    )


def render(result, run_id):
    """The comment body for one final result; bounded to MAX_BODY_CHARS."""
    pull = result.get("pull_request") or {}
    repository, number = pull.get("repository"), pull.get("number")
    if not repository or not number:
        raise VeriFlowError("The result names no pull request to comment on")
    head = pull.get("head_sha") or ""
    cwes = result.get("cwes") or {}
    state = result.get("state")
    lines = [
        marker(repository, number),
        f"### VeriFlow PR scan: {escape_text(STATE_LABELS.get(state, state or 'unknown'))}",
        "",
        f"> {NOTICE}",
        "",
        " · ".join(
            [
                f"**Head** `{head[:12]}`" if head else "**Head** —",
                "**CWEs** " + (", ".join(escape_text(c) for c in cwes.get("effective", [])) or "—"),
                "**Unsupported** "
                + (", ".join(escape_text(c) for c in cwes.get("unsupported", [])) or "none"),
                f"**Run** `{run_id}`",
            ]
        ),
        "",
    ]
    if state == "failed":
        failure_info = result.get("failure") or {}
        lines += [
            f"The scan failed at step {escape_text(str(failure_info.get('step') or 'unknown'))}: "
            f"{safe_text(failure_info.get('error'), 300)}",
            "",
        ]
    candidates = result.get("candidates") or []
    rows = sorted(
        (c for c in candidates if triaged(c)),
        key=lambda c: (
            not gate_passed(c["triage"]),
            ASSESSMENT_ORDER.get(c["triage"].get("model_assessment_unverified"), 3),
            c.get("path") or "",
            c.get("line") or 0,
        ),
    )
    footer = footer_lines(result, candidates)
    if rows:
        header = [
            "| CWE | Location | Origin | Relevance | Model assessment (unverified) "
            "| Confidence (model-reported, not calibrated) | Gate |",
            "|---|---|---|---|---|---|---|",
        ]
        lines += header
        blocks, shown = [], 0
        budget = MAX_BODY_CHARS - len("\n".join(lines + footer)) - 200
        for candidate in rows:
            row = "| " + " | ".join(row_cells(candidate, repository, head)) + " |"
            block = details(candidate)
            if len(row) + len(block) + 2 > budget:
                break
            budget -= len(row) + len(block) + 2
            lines.insert(len(lines), row)
            blocks.append(block)
            shown += 1
        lines += [""] + blocks
        if shown < len(rows):
            lines += ["", f"{len(rows) - shown} more triaged candidates are in the full result."]
    elif state != "failed":
        lines += ["No candidate was triaged for this change.", ""]
    body = "\n".join(lines + [""] + footer)
    return body[:MAX_BODY_CHARS]


def footer_lines(result, candidates):
    reasons = Counter(
        c["triage"].get("reason") or c["triage"].get("state") for c in candidates if not triaged(c)
    )
    lines = []
    if reasons:
        lines.append(
            "- **Not triaged:** "
            + ", ".join(f"{escape_text(str(k))} {v}" for k, v in sorted(reasons.items()))
        )
    gaps = Counter(gap.get("kind") for gap in result.get("coverage_gaps") or [])
    if gaps:
        items = sorted(gaps.items())[:MAX_GAPS]
        lines.append(
            "- **Coverage gaps:** " + ", ".join(f"{escape_text(str(k))} {v}" for k, v in items)
        )
    llm = result.get("llm") or {}
    lines.append(
        f"- **Model use:** {llm.get('discovery_calls', 0)} discovery and "
        f"{llm.get('triage_calls', 0)} triage calls, {llm.get('cache_hits', 0)} cache hits, "
        f"{llm.get('input_tokens', 0)} input and {llm.get('output_tokens', 0)} output tokens."
    )
    if result.get("reused_from"):
        lines.append(f"- Reused the finished result of run `{result['reused_from']}`.")
    return lines


# Publication


def _json(client, method, url, token, limits, what, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    headers = api_headers(token)
    if data is not None:
        headers["Content-Type"] = "application/json"
    response = client.send(
        method, url, headers, data, limits.max_response_bytes, limits.request_timeout_seconds
    )
    if not 200 <= response.status < 300:
        if response.status == 403 and method != "GET":
            raise VeriFlowError("The host PAT may not write pull request comments (HTTP 403)")
        raise failure(response, what)
    try:
        return json.loads(response.body) if response.body else {}
    except (ValueError, UnicodeError):
        raise VeriFlowError(f"GitHub returned malformed JSON for the {what}") from None


def find_comment(client, api, owner, repo, number, token, limits, login, mark):
    """The PAT user's comment that starts with the marker; another author's copy is ignored."""
    for page in range(1, MAX_COMMENT_PAGES + 1):
        items = _json(
            client,
            "GET",
            f"{api}/repos/{owner}/{repo}/issues/{number}/comments?per_page=100&page={page}",
            token,
            limits,
            "pull request comment list",
        )
        if not isinstance(items, list):
            raise VeriFlowError("GitHub returned an unexpected comment list")
        for item in items:
            if (
                isinstance(item, dict)
                and (item.get("user") or {}).get("login") == login
                and isinstance(item.get("body"), str)
                and item["body"].startswith(mark)
                and type(item.get("id")) is int
            ):
                return item
        if len(items) < 100:
            return None
    return None


def publish(client, host, token, limits, repository, number, body, known_id=None, login=None):
    """Edit the marker comment, or create it; returns (action, comment id, comment url).

    A retry after a lost response finds the comment by its marker, so it never makes a second.
    """
    _, owner, repo = repository.split("/")
    api = host.api
    if login is None:
        login = _json(client, "GET", f"{api}/user", token, limits, "token owner").get("login")
        if not isinstance(login, str) or not login:
            raise VeriFlowError("GitHub did not name the owner of the host PAT")
    mark = marker(repository, number)
    existing = None
    if known_id is not None:
        try:
            existing = _json(
                client,
                "GET",
                f"{api}/repos/{owner}/{repo}/issues/comments/{known_id}",
                token,
                limits,
                "comment",
            )
            if (existing.get("user") or {}).get("login") != login or not str(
                existing.get("body", "")
            ).startswith(mark):
                existing = None
        except VeriFlowError:
            existing = None
    if existing is None:
        existing = find_comment(client, api, owner, repo, number, token, limits, login, mark)
    if existing is not None:
        updated = _json(
            client,
            "PATCH",
            f"{api}/repos/{owner}/{repo}/issues/comments/{existing['id']}",
            token,
            limits,
            "comment",
            {"body": body},
        )
        return "updated", existing["id"], updated.get("html_url") or existing.get("html_url")
    created = _json(
        client,
        "POST",
        f"{api}/repos/{owner}/{repo}/issues/{number}/comments",
        token,
        limits,
        "comment",
        {"body": body},
    )
    if type(created.get("id")) is not int:
        raise VeriFlowError("GitHub returned an unexpected comment document")
    return "posted", created["id"], created.get("html_url")


def body_sha256(body):
    return hashlib.sha256(body.encode()).hexdigest()
