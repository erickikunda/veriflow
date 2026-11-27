"""PR-scan REST routes over the service; JSON only, bearer tokens, no source in errors."""

from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, Path, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response

from veriflow.domain import VeriFlowError
from veriflow.pr_scan_cwes import catalog_summary
from veriflow.pr_scan_service import ApiError, PreviewBody, ScanRequestBody

MAX_BODY_BYTES = 64 * 1024
RunId = Annotated[str, Path(pattern=r"^[0-9a-f-]{36}$")]
SAFE_HEADERS = {"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"}
MEDIA = {
    "markdown": "text/markdown; charset=utf-8",
    "html": "text/html; charset=utf-8",
    "scan-csv": "text/csv; charset=utf-8",
    "candidates-csv": "text/csv; charset=utf-8",
    "sarif": "application/sarif+json",
}


def create_app(service):
    app = FastAPI(
        title="VeriFlow PR scan API",
        version="1",
        description=(
            "Evidence-backed vulnerability candidates for GitHub pull requests. Results are "
            "candidates and unverified model output, never a security verdict."
        ),
    )

    @app.middleware("http")
    async def bounded(request: Request, call_next):
        declared = request.headers.get("content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > MAX_BODY_BYTES):
            return error(ApiError(413, "body_too_large", "The request body exceeds 64 KiB"))
        response = await call_next(request)
        response.headers.update(SAFE_HEADERS)
        return response

    @app.exception_handler(ApiError)
    async def api_error(request, exc):
        return error(exc)

    @app.exception_handler(VeriFlowError)
    async def veriflow_error(request, exc):
        return error(ApiError(400, "invalid_request", str(exc)))

    @app.exception_handler(RequestValidationError)
    async def invalid(request, exc):
        # Name the fields only; FastAPI's default echoes the submitted values.
        fields = sorted(
            {".".join(str(part) for part in item["loc"] if part != "body") for item in exc.errors()}
        )
        return error(
            ApiError(422, "invalid_request", "The request has invalid fields", ", ".join(fields))
        )

    def caller(authorization: Annotated[str | None, Header()] = None):
        return service.authenticate(authorization)

    Caller = Annotated[dict, Depends(caller)]

    @app.post("/v1/pr-scans", status_code=202, tags=["pr-scans"])
    def submit(
        body: ScanRequestBody,
        token: Caller,
        idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
    ):
        """Queue a scan; with wait_seconds, wait up to that long for the result."""
        status, document = service.submit(token, body, idempotency_key)
        return JSONResponse(document, status_code=status)

    @app.post("/v1/pr-scans/preview", tags=["pr-scans"])
    def preview(body: PreviewBody, token: Caller):
        """Resolve the pull request and the plan; no archive, scan or model call."""
        return service.preview(token, body)

    @app.get("/v1/pr-scans", tags=["pr-scans"])
    def history(
        token: Caller,
        repository: Annotated[str | None, Query(max_length=400)] = None,
        number: Annotated[int | None, Query(ge=1)] = None,
        head_sha: Annotated[str | None, Query(pattern=r"^[0-9a-f]{40}([0-9a-f]{24})?$")] = None,
        state: Annotated[str | None, Query(max_length=30)] = None,
        cursor: Annotated[str | None, Query(max_length=200)] = None,
        limit: Annotated[int, Query(ge=1, le=100)] = 50,
    ):
        """Runs the token may see, newest first; repository is host/owner/repo."""
        return service.list(token, repository, number, head_sha, state, cursor, limit)

    @app.get("/v1/pr-scans/{run_id}", tags=["pr-scans"])
    def status(run_id: RunId, token: Caller):
        return service.status(run_id, token)

    @app.get("/v1/pr-scans/{run_id}/result", tags=["pr-scans"])
    def result(run_id: RunId, token: Caller):
        """The full result JSON; 409 while the scan is not final."""
        return service.result(run_id, token)

    @app.get("/v1/pr-scans/{run_id}/events", tags=["pr-scans"])
    def events(
        run_id: RunId,
        token: Caller,
        after: Annotated[int, Query(ge=0)] = 0,
        limit: Annotated[int, Query(ge=1, le=100)] = 100,
    ):
        return service.events(run_id, token, after, limit)

    @app.get("/v1/pr-scans/{run_id}/candidates/{candidate_id}", tags=["pr-scans"])
    def candidate(
        run_id: RunId,
        candidate_id: Annotated[str, Path(pattern=r"^[0-9a-f-]{36}$")],
        token: Caller,
    ):
        """One candidate with its evidence bundle and triage history."""
        return service.candidate(run_id, candidate_id, token)

    @app.get("/v1/pr-scans/{run_id}/reports", tags=["reports"])
    def reports(run_id: RunId, token: Caller):
        return service.reports(run_id, token)

    @app.get("/v1/pr-scans/{run_id}/reports/{report_id}", tags=["reports"])
    def report(
        run_id: RunId,
        report_id: Annotated[str, Path(pattern=r"^[0-9a-f]{64}$")],
        token: Caller,
        format: Literal["json", "markdown", "html", "scan-csv", "candidates-csv", "sarif"] = "json",
    ):
        """One immutable profile report; non-JSON formats download and never render inline."""
        body = service.report(run_id, report_id, token, format)
        if format == "json":
            return body
        extension = {"markdown": "md", "scan-csv": "csv", "candidates-csv": "csv"}.get(
            format, format
        )
        name = f"report-{report_id[:12]}.{extension}"
        return Response(
            body if isinstance(body, bytes) else body.encode("utf-8"),
            media_type=MEDIA[format],
            headers={
                "Content-Disposition": f'attachment; filename="{name}"',
                "Content-Security-Policy": "sandbox; default-src 'none'",
            },
        )

    @app.get("/v1/pr-scans/{run_id}/summary", tags=["reports"])
    def summary(run_id: RunId, token: Caller):
        """The PR-level Markdown view (the comment body), as a download."""
        return Response(
            service.summary(run_id, token).encode("utf-8"),
            media_type=MEDIA["markdown"],
            headers={
                "Content-Disposition": f'attachment; filename="pr-scan-{run_id[:8]}.md"',
                "Content-Security-Policy": "sandbox; default-src 'none'",
            },
        )

    @app.get("/v1/pr-scans/{run_id}/comment", tags=["comments"])
    def comment_state(run_id: RunId, token: Caller):
        """not_requested, pending, posted, updated, skipped_newer_run, skipped_* or failed."""
        return service.comment(run_id, token)

    @app.post("/v1/pr-scans/{run_id}/comment", tags=["comments"])
    def comment_now(run_id: RunId, token: Caller):
        """Post or refresh the comment for a final run; 409 while the run is not final."""
        return service.comment_now(run_id, token)

    @app.post("/v1/pr-scans/{run_id}/cancel", tags=["pr-scans"])
    def cancel(run_id: RunId, token: Caller):
        """Stop the scan; model calls already in flight finish and are recorded."""
        return service.cancel(run_id, token)

    @app.post("/v1/pr-scans/{run_id}/rescan", status_code=202, tags=["pr-scans"])
    def rescan(run_id: RunId, token: Caller):
        """A new run of the same request at the pull request's current head."""
        status, document = service.rescan(token, run_id)
        return JSONResponse(document, status_code=status)

    @app.get("/v1/cwes", tags=["catalog"])
    def cwes(token: Caller):
        return {**catalog_summary(service.store), "default_cwes": service.config.default_cwes}

    @app.get("/v1/config", tags=["catalog"])
    def config(token: Caller):
        return service.config_view()

    @app.get("/v1/usage", tags=["operations"])
    def usage(
        token: Caller,
        start: Annotated[str | None, Query(alias="from", max_length=10)] = None,
        end: Annotated[str | None, Query(alias="to", max_length=10)] = None,
    ):
        """This token's model use by day: calls, cache hits, tokens and recorded charges."""
        return service.usage(token, start, end)

    @app.get("/v1/health", tags=["operations"])
    def health():
        return {"status": "alive"}

    @app.get("/v1/ready", tags=["operations"])
    def ready():
        view = service.ready()
        return JSONResponse(view, status_code=200 if view["ready"] else 503)

    return app


def error(exc):
    return JSONResponse(exc.body(), status_code=exc.status, headers={**exc.headers, **SAFE_HEADERS})
