"""Ask a VeriFlow server to scan this pull request; never checks out or runs PR code.

Standard library only, Python 3.9 or later. The VeriFlow server writes the PR comment; this
script submits, waits, writes a job summary and sets outputs. A model assessment is a review
signal, never a verdict.
"""

import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

FINAL = {"completed", "completed_with_gaps", "no_supported_cwe", "failed", "cancelled"}
FAIL_ON = {"never", "needs-review", "scan-error"}
CWE = re.compile(r"(?:cwe-?)?0*[1-9][0-9]{0,4}", re.IGNORECASE)
PR_EVENTS = {"pull_request", "pull_request_target"}
SUPPORTED = PR_EVENTS | {"workflow_dispatch", "issue_comment"}


class ActionError(Exception):
    """A configuration or server failure; the message never contains a token."""


class Skip(Exception):
    """Nothing to do for this event; the job succeeds."""


def setting(env, name, default=""):
    return env.get(name, default).strip()


def flag(env, name, default):
    value = setting(env, name, default).lower()
    if value not in {"true", "false"}:
        raise ActionError(f"{name} must be true or false")
    return value == "true"


def parse_cwes(text):
    items = [item for item in re.split(r"[\s,]+", text or "") if item]
    for item in items:
        if not CWE.fullmatch(item):
            raise ActionError("cwes must be CWE identifiers such as CWE-89, separated by spaces")
    return items


def parse_command(body, command):
    """CWEs and mode from `/veriflow scan [CWE-89 ...] [--replace]` on the first line."""
    first = (body or "").strip().splitlines()[0] if (body or "").strip() else ""
    if first != command and not first.startswith(command + " "):
        raise Skip("The comment is not a VeriFlow command")
    words = first[len(command) :].split()
    mode = "replace" if "--replace" in words else None
    words = [word for word in words if word != "--replace"]
    unknown = [word for word in words if not CWE.fullmatch(word)]
    if unknown:
        raise ActionError("The command accepts only CWE identifiers and --replace")
    return words, mode


def request_from_event(env, event):
    """(PR number, CWEs, mode) for this event, or Skip."""
    name = setting(env, "GITHUB_EVENT_NAME")
    cwes, mode = parse_cwes(setting(env, "VERIFLOW_CWES")), setting(env, "VERIFLOW_CWE_MODE", "add")
    if name in PR_EVENTS:
        pull = event.get("pull_request") or {}
        if pull.get("draft") and not flag(env, "VERIFLOW_INCLUDE_DRAFTS", "false"):
            raise Skip("Draft pull requests are not scanned; set include-drafts to scan them")
        number = pull.get("number")
    elif name == "workflow_dispatch":
        inputs = event.get("inputs") or {}
        number = inputs.get("pr_number")
        if inputs.get("cwes"):
            cwes = parse_cwes(inputs["cwes"])
        mode = inputs.get("cwe_mode") or mode
    elif name == "issue_comment":
        issue = event.get("issue") or {}
        if not issue.get("pull_request"):
            raise Skip("The comment is on an issue, not a pull request")
        comment = event.get("comment") or {}
        allowed = {
            item.strip().upper()
            for item in setting(
                env, "VERIFLOW_ALLOWED_ASSOCIATIONS", "OWNER,MEMBER,COLLABORATOR"
            ).split(",")
            if item.strip()
        }
        words, command_mode = parse_command(
            comment.get("body"), setting(env, "VERIFLOW_COMMAND", "/veriflow scan")
        )
        if str(comment.get("author_association", "")).upper() not in allowed:
            raise Skip("The comment author may not start a scan")
        number = issue.get("number")
        cwes, mode = words or cwes, command_mode or mode
    else:
        raise Skip(f"The {name or 'unknown'} event is not supported")
    try:
        number = int(number)
        if number < 1:
            raise ValueError
    except (TypeError, ValueError):
        raise ActionError("The event names no pull request number") from None
    if mode not in {"add", "replace"}:
        raise ActionError("cwe-mode must be add or replace")
    if mode == "replace" and not cwes:
        raise ActionError("cwe-mode replace needs at least one CWE")
    return number, cwes, mode


class Http:
    """JSON over HTTPS (HTTP only for localhost); bounded retries for 429 and 5xx."""

    def __init__(self, base, bearer, sleep=time.sleep, opener=None):
        parts = urllib.parse.urlsplit(base)
        local = parts.hostname in {"localhost", "127.0.0.1", "::1"}
        if parts.scheme != "https" and not (parts.scheme == "http" and local):
            raise ActionError("api-url must use HTTPS")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise ActionError("api-url must be a plain base URL")
        self.base, self.bearer, self.sleep = base.rstrip("/"), bearer, sleep
        self.opener = opener or urllib.request.build_opener()

    def call(self, method, path, body=None, headers=None, attempts=5):
        data = json.dumps(body).encode() if body is not None else None
        for attempt in range(1, attempts + 1):
            request = urllib.request.Request(
                self.base + path,
                data=data,
                method=method,
                headers={
                    "Authorization": f"Bearer {self.bearer}",
                    "Accept": "application/json",
                    "User-Agent": "veriflow-github-action",
                    **({"Content-Type": "application/json"} if data is not None else {}),
                    **(headers or {}),
                },
            )
            try:
                with self.opener.open(request, timeout=30) as response:
                    return response.status, json.loads(response.read() or b"null")
            except urllib.error.HTTPError as exc:
                status = exc.code
                try:
                    payload = json.loads(exc.read() or b"null")
                except ValueError:
                    payload = None
                if status not in {429, 500, 502, 503, 504} or attempt == attempts:
                    return status, payload
                delay = exc.headers.get("Retry-After", "")
            except (urllib.error.URLError, OSError):
                if attempt == attempts:
                    raise ActionError("The VeriFlow API is not reachable") from None
                delay = ""
            self.sleep(min(int(delay) if delay.isdigit() else 2**attempt, 60))
        raise ActionError("The VeriFlow API did not answer")


def oidc_token(env, audience, opener=None):
    url, secret = env.get("ACTIONS_ID_TOKEN_REQUEST_URL"), env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if not url or not secret:
        raise ActionError("No api-token and no OIDC: add `permissions: id-token: write`")
    request = urllib.request.Request(
        url + ("&" if "?" in url else "?") + urllib.parse.urlencode({"audience": audience}),
        headers={"Authorization": f"Bearer {secret}", "Accept": "application/json"},
    )
    try:
        with (opener or urllib.request.build_opener()).open(request, timeout=30) as response:
            value = json.loads(response.read()).get("value")
    except (urllib.error.URLError, OSError, ValueError, AttributeError):
        raise ActionError("GitHub did not issue an OIDC token") from None
    if not isinstance(value, str) or not value:
        raise ActionError("GitHub did not issue an OIDC token")
    return value


def error_text(payload, status):
    error = (payload or {}).get("error") if isinstance(payload, dict) else None
    if isinstance(error, dict):
        field = f" ({error['field']})" if error.get("field") else ""
        return f"HTTP {status} {error.get('code')}: {error.get('message')}{field}"
    return f"HTTP {status}"


def counts(result):
    triaged = [c for c in result.get("candidates", []) if c.get("triage", {}).get("source")]
    review = [
        c
        for c in triaged
        if c["triage"].get("state") == "completed"
        and c["triage"].get("model_assessment_unverified") == "needs_review"
    ]
    return len(result.get("candidates", [])), len(triaged), len(review)


def summary_markdown(api, run_id, status, result):
    lines = ["### VeriFlow PR scan", ""]
    lines.append(f"- Run: `{run_id}` ({api}/v1/pr-scans/{run_id})")
    lines.append(f"- State: `{status.get('state')}`")
    if result is not None:
        total, triaged, review = counts(result)
        cwes = result.get("cwes") or {}
        lines.append(f"- Candidates: {total}; triaged: {triaged}; model `needs_review`: {review}")
        if cwes.get("unsupported"):
            lines.append("- Unsupported CWEs: " + ", ".join(f"`{c}`" for c in cwes["unsupported"]))
    if status.get("comment_url"):
        lines.append(f"- Comment: {status['comment_url']}")
    lines += [
        "",
        "Candidates and unverified model assessments; not a security verdict. "
        "Zero candidates does not mean that the change is safe.",
    ]
    return "\n".join(lines) + "\n"


def write_file(env, name, text):
    path = env.get(name)
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(text)


def run(env, event, http_factory=Http, sleep=time.sleep, clock=time.monotonic, opener=None):
    """Return the exit code; outputs and the summary go to the GitHub files."""
    try:
        fail_on = setting(env, "VERIFLOW_FAIL_ON", "never")
        if fail_on not in FAIL_ON:
            raise ActionError("fail-on must be never, needs-review or scan-error")
        api = setting(env, "VERIFLOW_API_URL")
        if not api:
            raise ActionError("api-url is required")
        try:
            number, cwes, mode = request_from_event(env, event)
        except Skip as skip:
            print(f"::notice::VeriFlow: {skip}")
            return 0
        server, repository = (
            setting(env, "GITHUB_SERVER_URL", "https://github.com"),
            setting(env, "GITHUB_REPOSITORY"),
        )
        if not repository:
            raise ActionError("GITHUB_REPOSITORY is not set")
        bearer = setting(env, "VERIFLOW_API_TOKEN")
        if not bearer:
            bearer = oidc_token(env, setting(env, "VERIFLOW_OIDC_AUDIENCE", "veriflow"), opener)
        print(f"::add-mask::{bearer}")
        http = http_factory(api, bearer, sleep)
        run_url = (
            f"{server}/{repository}/actions/runs/{env['GITHUB_RUN_ID']}"
            if env.get("GITHUB_RUN_ID")
            else ""
        )
        body = {
            "pr_url": f"{server}/{repository}/pull/{number}",
            "cwe_mode": mode,
            "comment": flag(env, "VERIFLOW_COMMENT", "true"),
            "trigger": {
                "source": "github_action",
                "event": setting(env, "GITHUB_EVENT_NAME"),
                "actor": setting(env, "GITHUB_ACTOR")[:100],
                "workflow_run_url": run_url,
            },
        }
        if cwes:
            body["cwes"] = cwes
        key = ":".join(
            [
                "gha",
                env.get("GITHUB_RUN_ID", "local"),
                env.get("GITHUB_RUN_ATTEMPT", "1"),
                str(number),
            ]
        )
        status, accepted = http.call("POST", "/v1/pr-scans", body, {"Idempotency-Key": key})
        if status not in (200, 202):
            raise ActionError("The scan was not accepted: " + error_text(accepted, status))
        run_id = accepted["run_id"]
        print(f"VeriFlow run {run_id}: {api}/v1/pr-scans/{run_id}")
        deadline = clock() + 60 * float(setting(env, "VERIFLOW_WAIT_MINUTES", "20") or 20)
        # The first poll waits 5 s; tests may shorten it with VERIFLOW_POLL_START_SECONDS.
        delay = float(setting(env, "VERIFLOW_POLL_START_SECONDS", "5") or 5)
        view = {"state": accepted.get("state")}
        while view.get("state") not in FINAL and clock() < deadline:
            sleep(delay)
            delay = min(delay * 2, 30)
            code, view = http.call("GET", f"/v1/pr-scans/{run_id}")
            if code != 200:
                raise ActionError("The scan status is not readable: " + error_text(view, code))
        result = None
        if view.get("state") in FINAL and view.get("state") != "cancelled":
            code, result = http.call("GET", f"/v1/pr-scans/{run_id}/result")
            if code != 200:
                result = None
        # A comment is written right after the scan ends; read its link once more.
        code, latest = http.call("GET", f"/v1/pr-scans/{run_id}")
        if code == 200:
            view = latest
        total, _, review = counts(result) if result else (0, 0, 0)
        outputs = {
            "run-id": run_id,
            "state": view.get("state", "unknown"),
            "candidates": str(total),
            "needs-review": str(review),
            "comment-url": view.get("comment_url") or "",
            "result-url": f"{api}/v1/pr-scans/{run_id}/result",
        }
        write_file(env, "GITHUB_OUTPUT", "".join(f"{k}={v}\n" for k, v in outputs.items()))
        write_file(env, "GITHUB_STEP_SUMMARY", summary_markdown(api, run_id, view, result))
        state = view.get("state")
        if state not in FINAL:
            print(f"::warning::VeriFlow: the scan is still {state}; it continues on the server")
            return 1 if fail_on == "scan-error" else 0
        if state == "failed" and fail_on in {"scan-error", "needs-review"}:
            print("::error::VeriFlow: the scan failed")
            return 1
        if review and fail_on == "needs-review":
            print(f"::error::VeriFlow: {review} candidate(s) need review (unverified)")
            return 1
        return 0
    except ActionError as exc:
        print(f"::error::VeriFlow: {exc}")
        return 1


def main():
    path = os.environ.get("GITHUB_EVENT_PATH")
    event = {}
    if path and os.path.isfile(path):
        with open(path, encoding="utf-8") as handle:
            event = json.load(handle)
    sys.exit(run(dict(os.environ), event))


if __name__ == "__main__":
    main()
