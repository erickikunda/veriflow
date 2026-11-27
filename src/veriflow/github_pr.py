"""Bounded GitHub pull request resolution and head-commit acquisition; never runs PR code."""

import csv
import hashlib
import json
import re
import shutil
import ssl
import tarfile
import tempfile
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from pydantic import ValidationError

from veriflow.acquisition_provenance import inventory_sha256
from veriflow.domain import FileRecord, IntakeSpec, VeriFlowError
from veriflow.git_transport import transport_settings
from veriflow.pr_scan_config import read_token

API_VERSION = "2022-11-28"
USER_AGENT = "veriflow-pr-scan"
PAGE_SIZE = 100
SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
OWNER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_-]{0,38})")
REPO = re.compile(r"[A-Za-z0-9._-]{1,100}")
PATH = re.compile(
    r"/(?P<owner>[^/]+)/(?P<repo>[^/]+)/pull/(?P<number>[1-9][0-9]{0,9})"
    r"(?:/(?:files|commits|checks))?/?"
)
STATUSES = {"added", "removed", "modified", "renamed", "copied", "changed", "unchanged"}
HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
LFS = b"version https://git-lfs.github.com/spec/v1\n"
MAX_RECORDED_OMISSIONS = 500
LIMITATIONS = [
    "Head commit only; base, merge base and history are not acquired",
    "Links, special files, Git LFS pointers and files over the size limit are omitted",
    "The changed-file list is GitHub's view of the pull request at resolution time",
    "Remote history and GitHub's archive are not cryptographically authenticated",
]


@dataclass(frozen=True)
class PullRef:
    host: str
    owner: str
    repo: str
    number: int

    @property
    def identity(self):
        """Case-folded `host/owner/repo`; GitHub names are case-insensitive."""
        return f"{self.host}/{self.owner}/{self.repo}".lower()

    @property
    def url(self):
        return f"https://{self.host}/{self.owner}/{self.repo}/pull/{self.number}"

    @property
    def repo_id(self):
        """A readable intake identifier that differs for each host/owner/repo."""
        digest = hashlib.sha256(self.identity.encode()).hexdigest()[:12]
        readable = re.sub(r"[^A-Za-z0-9._-]", "-", f"{self.owner}.{self.repo}".lower())[:80]
        return f"{readable.lstrip('.-_') or 'repo'}-{digest}"


def parse_pr_url(value, config):
    """Only `https://{configured host}/{owner}/{repo}/pull/{n}`; the error never repeats it."""
    if not isinstance(value, str) or len(value) > 2048 or not value.isascii():
        raise VeriFlowError("pr_url must be a GitHub pull request URL")
    if any(c.isspace() or ord(c) < 32 for c in value):
        raise VeriFlowError("pr_url must be a GitHub pull request URL")
    parts = urlsplit(value)
    match = PATH.fullmatch(parts.path)
    if (
        parts.scheme != "https"
        or parts.username is not None
        or parts.password is not None
        or parts.port is not None
        or parts.query
        or parts.fragment
        or not parts.hostname
        or match is None
        or not OWNER.fullmatch(match["owner"])
        or not REPO.fullmatch(match["repo"])
        or match["repo"] in {".", ".."}
        or match["repo"].lower().endswith(".git")
    ):
        raise VeriFlowError("pr_url must be a GitHub pull request URL")
    host = parts.hostname.lower()
    config.host(host)
    return PullRef(host, match["owner"], match["repo"], int(match["number"]))


@dataclass(frozen=True)
class Response:
    status: int
    headers: dict
    body: bytes


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class HttpClient:
    """HTTPS only, no redirects, explicit CA and proxy; never reads proxy settings from env."""

    def __init__(self, ca=None, proxy=None):
        context = ssl.create_default_context()
        if ca is not None:
            context = ssl.create_default_context(cadata=ca.decode("ascii"))
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"https": proxy} if proxy else {}),
            urllib.request.HTTPSHandler(context=context),
            NoRedirect(),
        )

    def _open(self, url, headers, timeout, method="GET", data=None):
        if not url.startswith("https://"):
            raise VeriFlowError("GitHub transport accepts HTTPS URLs only")
        request = urllib.request.Request(url, headers=headers, method=method, data=data)
        try:
            return self.opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as exc:
            return exc
        except (urllib.error.URLError, OSError, ssl.SSLError):
            raise VeriFlowError("GitHub host is not reachable") from None

    def get(self, url, headers, limit, timeout):
        return self.send("GET", url, headers, None, limit, timeout)

    def send(self, method, url, headers, data, limit, timeout):
        """One request with an optional JSON body; a non-2xx body is never read."""
        with self._open(url, headers, timeout, method, data) as response:
            status = response.status if hasattr(response, "status") else response.code
            heads = {k.lower(): v for k, v in response.headers.items()}
            body = response.read(limit + 1) if 200 <= status < 300 else b""
        if len(body) > limit:
            raise VeriFlowError("GitHub response exceeds the configured limit")
        return Response(status, heads, body)

    def download(self, url, headers, target, limit, timeout):
        """Stream a 2xx body into target; any other status writes nothing."""
        with self._open(url, headers, timeout) as response:
            status = response.status if hasattr(response, "status") else response.code
            heads = {k.lower(): v for k, v in response.headers.items()}
            if not 200 <= status < 300:
                return Response(status, heads, b"")
            size = 0
            with Path(target).open("xb") as sink:
                while chunk := response.read(1024 * 1024):
                    size += len(chunk)
                    if size > limit:
                        raise VeriFlowError("GitHub archive exceeds the configured limit")
                    sink.write(chunk)
        return Response(status, heads, b"")


def client_for(host):
    return HttpClient(*transport_settings(host.ca_bundle, host.proxy))


def api_headers(token):
    return {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": API_VERSION,
        "User-Agent": USER_AGENT,
    }


def failure(response, what):
    """A safe message for a non-2xx response; the body is never repeated."""
    status = response.status
    if status == 401:
        return VeriFlowError("GitHub refused the host credential (HTTP 401)")
    if status in (403, 429) and (
        response.headers.get("x-ratelimit-remaining") == "0" or "retry-after" in response.headers
    ):
        reset = response.headers.get("retry-after") or response.headers.get("x-ratelimit-reset")
        suffix = f"; retry after {reset}" if reset and reset.isdigit() else ""
        return VeriFlowError(f"GitHub rate limit reached{suffix}")
    if status == 403:
        return VeriFlowError(f"The host credential may not read this {what} (HTTP 403)")
    if status == 404:
        return VeriFlowError(f"GitHub {what} not found, or not readable with the host credential")
    if 300 <= status < 400:
        return VeriFlowError(f"GitHub redirected the {what} request; redirects are refused")
    return VeriFlowError(f"GitHub {what} request failed (HTTP {status})")


def get_json(client, url, token, limits, what):
    response = client.get(
        url, api_headers(token), limits.max_response_bytes, limits.request_timeout_seconds
    )
    if response.status != 200:
        raise failure(response, what)
    try:
        return json.loads(response.body)
    except (ValueError, UnicodeError):
        raise VeriFlowError(f"GitHub returned malformed JSON for the {what}") from None


def merge(lines):
    """Sorted line numbers to inclusive [start, end] ranges."""
    ranges = []
    for line in sorted(set(lines)):
        if ranges and line == ranges[-1][1] + 1:
            ranges[-1][1] = line
        else:
            ranges.append([line, line])
    return ranges


def changed_lines(patch):
    """Head-side ranges from a unified-diff patch, or None when the patch does not parse.

    `added` are new or changed head lines. `deleted_before` names the head line that follows a
    removal, so a removed guard still marks the code after it. `hunks` are the head ranges that
    GitHub showed, with context.
    """
    if patch == "":
        return {"added": [], "deleted_before": [], "hunks": []}
    added, deleted, hunks = [], [], []
    head = remaining_old = remaining_new = 0
    in_hunk = False
    for line in patch.split("\n"):
        if line.startswith("@@"):
            match = HUNK.match(line)
            if match is None or (in_hunk and (remaining_old or remaining_new)):
                return None
            start, count = int(match[3]), int(match[4] if match[4] is not None else 1)
            remaining_old = int(match[2] if match[2] is not None else 1)
            remaining_new, head, in_hunk = count, start, True
            if count:
                hunks.append([start, start + count - 1])
        elif not in_hunk:
            return None
        elif line.startswith("\\") or (line == "" and not (remaining_old or remaining_new)):
            continue
        elif line.startswith("+") and remaining_new:
            added.append(head)
            head, remaining_new = head + 1, remaining_new - 1
        elif line.startswith("-") and remaining_old:
            deleted.append(head)
            remaining_old -= 1
        elif (line.startswith(" ") or line == "") and remaining_old and remaining_new:
            head, remaining_old, remaining_new = head + 1, remaining_old - 1, remaining_new - 1
        else:
            return None
    if remaining_old or remaining_new:
        return None
    return {"added": merge(added), "deleted_before": merge(deleted), "hunks": hunks}


def safe_path(value):
    if not isinstance(value, str) or not value or len(value.encode()) > 1024:
        return False
    parts = PurePosixPath(value).parts
    return not (
        value.startswith("/")
        or "\\" in value
        or any(ord(c) < 32 or ord(c) == 127 for c in value)
        or ".." in parts
        or ".git" in {p.lower() for p in parts}
    )


def _changed_file(item):
    if not isinstance(item, dict):
        raise ValueError
    path, status = item.get("filename"), item.get("status")
    previous = item.get("previous_filename")
    if not safe_path(path) or status not in STATUSES:
        raise ValueError
    if previous is not None and not safe_path(previous):
        raise ValueError
    patch = item.get("patch")
    entry = {"path": path, "status": status, "previous_path": previous}
    if not isinstance(patch, str):
        entry.update(patch_state="unavailable", ranges=None)
    else:
        ranges = changed_lines(patch)
        entry.update(patch_state="parsed" if ranges else "unparsed", ranges=ranges)
    return entry, len(patch.encode()) if isinstance(patch, str) else 0


def _pull_fields(pull, ref):
    try:
        head, base = pull["head"], pull["base"]
        fields = {
            "head_sha": head["sha"],
            "base_sha": base["sha"],
            "base_ref": base["ref"],
            "base_repo": base["repo"]["full_name"],
            "head_repo": (head.get("repo") or {}).get("full_name"),
            "state": pull["state"],
            "draft": pull.get("draft", False),
            "merged": pull.get("merged", False),
            "changed_files": pull["changed_files"],
        }
        if not (SHA.fullmatch(fields["head_sha"]) and SHA.fullmatch(fields["base_sha"])):
            raise ValueError
        if fields["base_repo"].lower() != f"{ref.owner}/{ref.repo}".lower():
            raise ValueError
        if fields["state"] not in {"open", "closed"} or type(fields["changed_files"]) is not int:
            raise ValueError
        if not isinstance(fields["base_ref"], str) or len(fields["base_ref"]) > 255:
            raise ValueError
        if fields["head_repo"] is not None and not isinstance(fields["head_repo"], str):
            raise ValueError
        return fields
    except (KeyError, TypeError, ValueError, AttributeError):
        raise VeriFlowError("GitHub returned an unexpected pull request document") from None


def read_pull(client, api, ref, token, limits):
    document = get_json(client, f"{api}/pulls/{ref.number}", token, limits, "pull request")
    return _pull_fields(document, ref)


def resolve_pull(ref, host, token, client, limits):
    """PR metadata and changed files bound to one head SHA; a moving head is refused."""
    api = f"{host.api}/repos/{ref.owner}/{ref.repo}"
    pull = read_pull(client, api, ref, token, limits)
    files, patch_bytes, truncated = [], 0, []
    wanted = min(pull["changed_files"], limits.max_changed_files)
    if pull["changed_files"] > limits.max_changed_files:
        if limits.on_limit == "fail":
            raise VeriFlowError("The pull request changes more files than the configured limit")
        truncated.append("max_changed_files")
    page = 1
    while len(files) < wanted:
        items = get_json(
            client,
            f"{api}/pulls/{ref.number}/files?per_page={PAGE_SIZE}&page={page}",
            token,
            limits,
            "pull request file list",
        )
        if not isinstance(items, list) or len(items) > PAGE_SIZE:
            raise VeriFlowError("GitHub returned an unexpected pull request file list")
        for item in items:
            try:
                entry, size = _changed_file(item)
            except ValueError:
                raise VeriFlowError("GitHub returned an unsupported changed file entry") from None
            if patch_bytes + size > limits.max_patch_bytes:
                if limits.on_limit == "fail":
                    raise VeriFlowError("The pull request patch exceeds the configured limit")
                truncated.append("max_patch_bytes")
                break
            patch_bytes += size
            files.append(entry)
            if len(files) == wanted:
                break
        if len(items) < PAGE_SIZE or "max_patch_bytes" in truncated:
            break
        page += 1
    if len({f["path"] for f in files}) != len(files):
        raise VeriFlowError("GitHub listed one changed path more than once")
    again = read_pull(client, api, ref, token, limits)
    if again["head_sha"] != pull["head_sha"]:
        raise VeriFlowError("The pull request head changed during resolution; submit it again")
    incomplete = len(files) < pull["changed_files"] and not truncated
    return {
        "schema_version": "1",
        "url": ref.url,
        "host": ref.host,
        "repository": ref.identity,
        "number": ref.number,
        **pull,
        "files": files,
        "patch_bytes": patch_bytes,
        "truncated": sorted(set(truncated)),
        # GitHub lists at most 3000 files for one pull request.
        "file_list_complete": not truncated and not incomplete,
    }


def fetch_archive(ref, host, token, client, sha, target, limits):
    """The head tarball; one redirect to an allowed archive host, without the token."""
    url = f"{host.api}/repos/{ref.owner}/{ref.repo}/tarball/{sha}"
    response = client.download(
        url, api_headers(token), target, limits.max_archive_bytes, limits.download_timeout_seconds
    )
    if response.status in (301, 302, 303, 307, 308):
        location = response.headers.get("location", "")
        parts = urlsplit(location)
        if (
            parts.scheme != "https"
            or parts.username is not None
            or parts.password is not None
            or parts.port is not None
            or (parts.hostname or "").lower() not in host.archives
        ):
            raise VeriFlowError("GitHub archive redirect names a host that is not allowed")
        headers = {"User-Agent": USER_AGENT}
        response = client.download(
            location, headers, target, limits.max_archive_bytes, limits.download_timeout_seconds
        )
    if response.status != 200:
        raise failure(response, "archive")


def repack(tarball, archive, limits):
    """Strip GitHub's top directory into a stored ZIP; returns files, omissions, bytes."""
    files, omissions, names = [], [], set()
    members = expanded = total = 0
    prefix = None
    try:
        with (
            tarfile.open(tarball, "r:gz") as source,
            zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_STORED) as target,
        ):
            while (member := source.next()) is not None:
                members += 1
                expanded += max(member.size, 0)
                if members > limits.max_members or expanded > limits.max_expanded_bytes:
                    raise VeriFlowError("GitHub archive exceeds the member or expansion limit")
                top, _, rest = member.name.partition("/")
                if prefix is None:
                    prefix = top
                if top != prefix or not top:
                    raise VeriFlowError("GitHub archive has an unexpected layout")
                if member.isdir() or not rest.strip("/"):
                    continue
                path = rest.rstrip("/")
                if not safe_path(path):
                    raise VeriFlowError("GitHub archive contains an unsupported path")
                if member.issym() or member.islnk():
                    omissions.append({"path": path, "reason": "link"})
                    continue
                if not member.isfile():
                    omissions.append({"path": path, "reason": "special_file"})
                    continue
                if member.size > limits.max_file_bytes:
                    omissions.append({"path": path, "reason": "file_too_large"})
                    continue
                if path.casefold() in names:
                    raise VeriFlowError("GitHub archive contains paths that differ only in case")
                handle = source.extractfile(member)
                data = handle.read(member.size + 1) if handle is not None else b""
                if len(data) != member.size:
                    raise VeriFlowError("GitHub archive member size mismatch")
                if data.startswith(LFS):
                    omissions.append({"path": path, "reason": "git_lfs_pointer"})
                    continue
                total += len(data)
                if len(files) + 1 > limits.max_files or total > limits.max_source_bytes:
                    raise VeriFlowError("GitHub archive exceeds the source file or byte limit")
                names.add(path.casefold())
                target.writestr(path, data)
                files.append(
                    {
                        "path": path,
                        "size_bytes": len(data),
                        "sha256": hashlib.sha256(data).hexdigest(),
                    }
                )
    except (tarfile.TarError, EOFError, OSError, zipfile.BadZipFile):
        raise VeriFlowError("GitHub archive is not a readable gzip TAR") from None
    if not files:
        raise VeriFlowError("GitHub archive contains no admissible source file")
    return files, omissions, total


def check_changed_files(pull, files, omissions):
    """Each changed head file must be in the archive or recorded as omitted."""
    present = {f["path"] for f in files} | {o["path"] for o in omissions}
    for changed in pull["files"]:
        if changed["status"] != "removed" and changed["path"] not in present:
            raise VeriFlowError("GitHub archive does not contain a changed pull request file")


def acquire_pull(pr_url, config, output, *, client=None, environ=None, pull=None):
    """Resolve one PR and write source.zip, pull-request.json, acquisition.json and input.csv.

    The output directory must not exist. On failure no source.zip or input.csv remains. A
    caller that already ran resolve_pull passes its result as pull; the archive is then read
    by that head SHA, so the metadata and the source still name one commit.
    """
    ref = parse_pr_url(pr_url, config)
    host = config.host(ref.host)
    token = read_token(host, environ)
    client = client or client_for(host)
    limits = config.limits
    output = Path(output).absolute()
    try:
        spec = IntakeSpec(
            repo_id=ref.repo_id,
            source_type="pvc",
            source_uri=str(output / "source.zip"),
            owner=host.owner,
            classification=host.classification,
        )
    except ValidationError:
        raise VeriFlowError("Invalid PR acquisition repository metadata") from None
    try:
        output.mkdir(mode=0o700)
    except FileExistsError:
        raise VeriFlowError("Acquisition output already exists; choose a new directory") from None
    receipt = {
        "schema_version": "1",
        "kind": "github_pr",
        "state": "failed",
        "url": ref.url,
        "repo_id": ref.repo_id,
        "model_calls": 0,
        "coverage_verified": False,
    }
    try:
        if pull is None:
            pull = resolve_pull(ref, host, token, client, limits)
        elif (pull["repository"], pull["number"]) != (ref.identity, ref.number):
            raise VeriFlowError("Resolved pull request metadata names another pull request")
        with tempfile.TemporaryDirectory(prefix=".pr-acquire-", dir=output) as directory:
            root = Path(directory)
            fetch_archive(ref, host, token, client, pull["head_sha"], root / "head.tar.gz", limits)
            with (root / "head.tar.gz").open("rb") as source:
                download_sha = hashlib.file_digest(source, "sha256").hexdigest()
            files, omissions, total = repack(root / "head.tar.gz", root / "source.zip", limits)
            check_changed_files(pull, files, omissions)
            with (root / "source.zip").open("rb") as source:
                archive_sha = hashlib.file_digest(source, "sha256").hexdigest()
            shutil.move(root / "source.zip", output / "source.zip")
        pull_bytes = (json.dumps(pull, indent=2, sort_keys=True) + "\n").encode()
        (output / "pull-request.json").write_bytes(pull_bytes)
        receipt.update(
            state="acquired",
            host=ref.host,
            repository=ref.identity,
            number=ref.number,
            head_sha=pull["head_sha"],
            base_sha=pull["base_sha"],
            head_repo=pull["head_repo"],
            pull_state=pull["state"],
            pull_request_sha256=hashlib.sha256(pull_bytes).hexdigest(),
            download_sha256=download_sha,
            archive_sha256=archive_sha,
            source_files=len(files),
            source_bytes=total,
            inventory_sha256=inventory_sha256([FileRecord(**f) for f in files]),
            omitted_files=len(omissions),
            omissions=omissions[:MAX_RECORDED_OMISSIONS],
            limitations=LIMITATIONS,
        )
        receipt_bytes = json.dumps(receipt, indent=2).encode()
        with (output / "input.csv").open("w", newline="") as target:
            row = spec.model_dump(exclude={"acquisition_data"}) | {
                "sha256": archive_sha,
                "acquisition_receipt": str(output / "acquisition.json"),
                "acquisition_sha256": hashlib.sha256(receipt_bytes).hexdigest(),
            }
            writer = csv.DictWriter(target, fieldnames=list(row))
            writer.writeheader()
            writer.writerow(row)
        (output / "acquisition.json").write_bytes(receipt_bytes)
        return receipt
    except Exception as exc:
        for name in ("source.zip", "input.csv", "pull-request.json"):
            (output / name).unlink(missing_ok=True)
        receipt.update(state="failed", error_type=type(exc).__name__)
        (output / "acquisition.json").write_text(json.dumps(receipt, indent=2))
        if isinstance(exc, VeriFlowError):
            raise
        raise VeriFlowError("PR acquisition failed; no scan input published") from None


def read_pull_request(output, receipt):
    """The PR metadata written next to a receipt, checked against the receipt digest."""
    raw = (Path(output) / "pull-request.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != receipt["pull_request_sha256"]:
        raise VeriFlowError("Pull request metadata differs from the acquisition receipt")
    return json.loads(raw)
