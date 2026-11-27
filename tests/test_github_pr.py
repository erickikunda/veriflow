import io
import json
import os
import tarfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from veriflow import github_pr
from veriflow.artifacts import ArtifactStore
from veriflow.cli import app
from veriflow.domain import VeriFlowError
from veriflow.github_pr import Response, acquire_pull, changed_lines, parse_pr_url
from veriflow.intake import process, submit
from veriflow.pr_scan_config import PrScanConfig, read_config, read_token
from veriflow.reports import publish_report, render_report

TOKEN = "ghp_SyntheticTokenValue0123456789"
ENTERPRISE_TOKEN = "ghe_EnterpriseTokenValue0123456789"
HEAD = "a" * 40
BASE = "b" * 40
ENV = {"GITHUB_COM_PAT": TOKEN, "GHE_PAT": ENTERPRISE_TOKEN}


def config(**limits):
    return PrScanConfig.model_validate_json(
        json.dumps(
            {
                "schema_version": "1",
                "default_cwes": ["CWE-89"],
                "hosts": [
                    {
                        "web_host": "github.com",
                        "token_env": "GITHUB_COM_PAT",
                        "classification": "internal",
                    },
                    {
                        "web_host": "github.example.com",
                        "token_env": "GHE_PAT",
                        "classification": "internal",
                    },
                ],
                "limits": limits,
            }
        )
    )


def tarball(files, top="octo-app-aaaaaaa", links=(), extra=()):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
        tar.pax_headers = {"comment": HEAD}
        directory = tarfile.TarInfo(top + "/")
        directory.type = tarfile.DIRTYPE
        tar.addfile(directory)
        for path, data in files.items():
            info = tarfile.TarInfo(f"{top}/{path}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for path, target in links:
            info = tarfile.TarInfo(f"{top}/{path}")
            info.type, info.linkname = tarfile.SYMTYPE, target
            tar.addfile(info)
        for info, data in extra:
            tar.addfile(info, io.BytesIO(data) if data is not None else None)
    return buffer.getvalue()


SOURCE = {
    "app.py": b"import os\n\ndef run(name):\n    os.system(name)\n",
    "lib/util.py": b"def helper():\n    return 1\n",
    "README.md": b"Synthetic\n",
}


def pull_doc(head=HEAD, changed=2, head_repo="octo/app", state="open"):
    return {
        "head": {"sha": head, "repo": {"full_name": head_repo} if head_repo else None},
        "base": {"sha": BASE, "ref": "main", "repo": {"full_name": "Octo/App"}},
        "state": state,
        "draft": False,
        "merged": False,
        "changed_files": changed,
    }


FILES = [
    {
        "filename": "app.py",
        "status": "modified",
        "patch": "@@ -1,3 +1,4 @@\n import os\n \n def run(name):\n+    os.system(name)",
    },
    {
        "filename": "lib/util.py",
        "status": "added",
        "patch": "@@ -0,0 +1,2 @@\n+def helper():\n+    return 1",
    },
]


class Seq(list):
    """Successive responses for one URL; the last one repeats."""


class FakeGitHub:
    """Routes exact URLs to responses and records each request's host and headers."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def _route(self, url, headers):
        self.calls.append((url, dict(headers)))
        value = self.routes.get(url)
        if isinstance(value, Seq):
            value = value.pop(0) if len(value) > 1 else value[0]
        if value is None:
            return Response(404, {}, b"")
        if isinstance(value, Response):
            return value
        if isinstance(value, bytes):
            return Response(200, {}, value)
        return Response(200, {}, json.dumps(value).encode())

    def get(self, url, headers, limit, timeout):
        response = self._route(url, headers)
        if len(response.body) > limit:
            raise VeriFlowError("GitHub response exceeds the configured limit")
        return response

    def download(self, url, headers, target, limit, timeout):
        response = self._route(url, headers)
        if response.status == 200:
            if len(response.body) > limit:
                raise VeriFlowError("GitHub archive exceeds the configured limit")
            Path(target).write_bytes(response.body)
        return Response(response.status, response.headers, b"")


def routes(
    api="https://api.github.com",
    archive="https://codeload.github.com/octo/app/tar.gz/x",
    pull=None,
    files=None,
    body=None,
):
    repo = f"{api}/repos/octo/app"
    return {
        f"{repo}/pulls/7": pull or pull_doc(),
        f"{repo}/pulls/7/files?per_page=100&page=1": FILES if files is None else files,
        f"{repo}/tarball/{HEAD}": Response(302, {"location": archive}, b""),
        archive: tarball(SOURCE) if body is None else body,
    }


URL = "https://github.com/octo/app/pull/7"


def acquire(tmp_path, fake, url=URL, cfg=None, name="out"):
    return acquire_pull(url, cfg or config(), tmp_path / name, client=fake, environ=ENV)


# URL and configuration


@pytest.mark.parametrize(
    "url",
    [
        URL,
        URL + "/",
        URL + "/files",
        "https://GitHub.com/octo/app/pull/7",
        "https://github.example.com/octo/app/pull/7/commits",
    ],
)
def test_pr_url_accepts_configured_hosts(url):
    ref = parse_pr_url(url, config())
    assert (ref.owner, ref.repo, ref.number) == ("octo", "app", 7)


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/octo/app/pull/7",
        "https://github.com/octo/app/pull/7?x=1",
        "https://github.com/octo/app/pull/7#top",
        "https://user:secret@github.com/octo/app/pull/7",
        "https://github.com:8443/octo/app/pull/7",
        "https://github.com/octo/app.git/pull/7",
        "https://github.com/octo/app/issues/7",
        "https://github.com/octo/app/pull/0",
        "https://github.com/../app/pull/7",
        "https://github.com/octo/app/pull/7 ",
    ],
)
def test_pr_url_rejects_other_shapes_without_echo(url):
    with pytest.raises(VeriFlowError) as error:
        parse_pr_url(url, config())
    assert "octo" not in str(error.value) and "secret" not in str(error.value)


def test_unknown_host_fails_before_any_network_call(tmp_path):
    fake = FakeGitHub({})
    with pytest.raises(VeriFlowError, match="not configured"):
        acquire(tmp_path, fake, url="https://gitlab.com/octo/app/pull/7")
    assert fake.calls == [] and not (tmp_path / "out").exists()


def test_host_defaults_for_each_github_product():
    cfg = PrScanConfig.model_validate_json(
        json.dumps(
            {
                "schema_version": "1",
                "default_cwes": [],
                "hosts": [
                    {"web_host": "github.com", "token_env": "A", "classification": "c"},
                    {"web_host": "git.corp.example", "token_env": "B", "classification": "c"},
                    {"web_host": "acme.ghe.com", "token_env": "C", "classification": "c"},
                ],
            }
        )
    )
    assert [(h.api, h.archives) for h in cfg.hosts] == [
        ("https://api.github.com", ("codeload.github.com",)),
        ("https://git.corp.example/api/v3", ("git.corp.example", "codeload.git.corp.example")),
        ("https://api.acme.ghe.com", ("acme.ghe.com", "codeload.acme.ghe.com")),
    ]


@pytest.mark.parametrize(
    ("change", "field"),
    [
        ({"token": TOKEN}, "hosts.0.token"),
        ({"token_file": "/x"}, "hosts.0"),
        ({"api_base": "http://api.github.com"}, "hosts.0"),
        ({"web_host": "GitHub.com"}, "hosts.0.web_host"),
    ],
)
def test_config_errors_name_fields_and_never_values(tmp_path, change, field):
    host = {"web_host": "github.com", "token_env": "PAT", "classification": "c"} | change
    path = tmp_path / "pr-scan.json"
    path.write_text(json.dumps({"schema_version": "1", "default_cwes": [], "hosts": [host]}))
    with pytest.raises(VeriFlowError, match=field.replace(".", r"\.")) as error:
        read_config(path)
    assert TOKEN not in str(error.value)


def test_config_rejects_duplicate_hosts_and_bad_cwes(tmp_path):
    host = {"web_host": "github.com", "token_env": "PAT", "classification": "c"}
    path = tmp_path / "pr-scan.json"
    path.write_text(json.dumps({"schema_version": "1", "default_cwes": [], "hosts": [host, host]}))
    with pytest.raises(VeriFlowError, match="Invalid"):
        read_config(path)
    path.write_text(json.dumps({"schema_version": "1", "default_cwes": ["x"], "hosts": [host]}))
    with pytest.raises(VeriFlowError, match="default_cwes"):
        read_config(path)


def test_token_sources_and_errors_never_contain_the_token(tmp_path):
    cfg = config()
    assert read_token(cfg.host("github.com"), ENV) == TOKEN
    with pytest.raises(VeriFlowError, match="Set GITHUB_COM_PAT"):
        read_token(cfg.host("github.com"), {})
    with pytest.raises(VeriFlowError, match="invalid format") as error:
        read_token(cfg.host("github.com"), {"GITHUB_COM_PAT": "bad token value"})
    assert "bad token" not in str(error.value)
    path = tmp_path / "token"
    path.write_text(TOKEN + "\n")
    host = cfg.host("github.com").model_copy(update={"token_env": None, "token_file": str(path)})
    assert read_token(host, {}) == TOKEN


def test_each_host_client_uses_only_its_own_transport(monkeypatch):
    seen = []
    monkeypatch.setattr(github_pr, "transport_settings", lambda ca, proxy: (ca, proxy))
    monkeypatch.setattr(github_pr, "HttpClient", lambda ca, proxy: seen.append((ca, proxy)))
    cfg = config()
    host = cfg.host("github.example.com").model_copy(update={"ca_bundle": "/corp-ca.pem"})
    github_pr.client_for(host)
    github_pr.client_for(cfg.host("github.com"))
    assert seen == [("/corp-ca.pem", None), (None, None)]


def test_same_owner_repo_on_two_hosts_is_two_repositories():
    one = parse_pr_url(URL, config())
    two = parse_pr_url("https://github.example.com/octo/app/pull/7", config())
    assert one.identity == "github.com/octo/app"
    assert two.identity == "github.example.com/octo/app"
    assert one.repo_id != two.repo_id and one.repo_id.startswith("octo.app-")


# Patch parsing


def test_changed_lines_added_deleted_and_hunks():
    patch = (
        "@@ -1,4 +1,4 @@\n a\n-b\n+B\n c\n d\n"
        "@@ -10,3 +10,2 @@\n x\n-guard()\n y\n\\ No newline at end of file"
    )
    assert changed_lines(patch) == {
        "added": [[2, 2]],
        "deleted_before": [[2, 2], [11, 11]],
        "hunks": [[1, 4], [10, 11]],
    }


def test_changed_lines_new_file_and_empty_patch():
    assert changed_lines("@@ -0,0 +1,3 @@\n+a\n+b\n+c")["added"] == [[1, 3]]
    assert changed_lines("") == {"added": [], "deleted_before": [], "hunks": []}


@pytest.mark.parametrize(
    "patch", ["no hunk", "@@ -1,2 +1,2 @@\n a", "@@ -1 +1 @@\n+a\n+b", "@@ bad @@\n+a"]
)
def test_changed_lines_refuses_inconsistent_patches(patch):
    assert changed_lines(patch) is None


# Acquisition


def test_github_com_acquisition_admits_through_intake(tmp_path, store):
    fake = FakeGitHub(routes())
    receipt = acquire(tmp_path, fake)
    output = tmp_path / "out"
    assert receipt["state"] == "acquired" and receipt["kind"] == "github_pr"
    assert receipt["repository"] == "github.com/octo/app" and receipt["head_sha"] == HEAD
    assert receipt["source_files"] == 3 and receipt["omitted_files"] == 0
    pull = github_pr.read_pull_request(output, receipt)
    assert pull["files"][0]["ranges"] == {
        "added": [[4, 4]],
        "deleted_before": [],
        "hunks": [[1, 4]],
    }
    assert pull["file_list_complete"] is True and pull["truncated"] == []
    batch = submit(store, output / "input.csv", output, "pr-acquired")
    result = process(store, ArtifactStore(store.root), batch)
    assert result["items"][0]["state"] == "snapshotted"
    report = publish_report(store, receipt["repo_id"], result["items"][0]["run_id"])
    provenance = report["acquisition_provenance"]
    assert provenance["kind"] == "github_pr" and provenance["state"] == "snapshot_bound"
    assert provenance["resolved_commit"] == HEAD and provenance["number"] == 7
    assert f"GitHub PR: {URL} head {HEAD}" in render_report(report, "html")
    # The token reached only the API host, and no file or database row holds it.
    for url, headers in fake.calls:
        sent = headers.get("Authorization", "")
        assert (TOKEN in sent) == url.startswith("https://api.github.com/")
    for path in [*output.rglob("*"), *store.root.rglob("*")]:
        if path.is_file():
            assert TOKEN.encode() not in path.read_bytes()


def test_enterprise_server_uses_its_api_base_and_token(tmp_path):
    api = "https://github.example.com/api/v3"
    archive = "https://github.example.com/_codeload/octo/app/legacy.tar.gz/x"
    fake = FakeGitHub(routes(api=api, archive=archive))
    receipt = acquire(tmp_path, fake, url="https://github.example.com/octo/app/pull/7")
    assert receipt["repository"] == "github.example.com/octo/app"
    api_calls = [headers for url, headers in fake.calls if url.startswith(api)]
    assert api_calls and all(h["Authorization"] == f"Bearer {ENTERPRISE_TOKEN}" for h in api_calls)
    assert all(TOKEN not in str(headers) for _, headers in fake.calls)


def test_enterprise_archive_served_without_redirect(tmp_path):
    api = "https://github.example.com/api/v3"
    table = routes(api=api)
    table[f"{api}/repos/octo/app/tarball/{HEAD}"] = tarball(SOURCE)
    receipt = acquire(tmp_path, FakeGitHub(table), url="https://github.example.com/octo/app/pull/7")
    assert receipt["state"] == "acquired"


@pytest.mark.parametrize("head_repo", ["someone/app-fork", None])
def test_fork_pull_requests_use_the_base_repository(tmp_path, head_repo):
    fake = FakeGitHub(routes(pull=pull_doc(head_repo=head_repo)))
    receipt = acquire(tmp_path, fake)
    assert receipt["head_repo"] == head_repo
    assert all("/repos/octo/app/" in url for url, _ in fake.calls if "api.github.com" in url)


def test_renamed_removed_and_binary_files(tmp_path):
    files = [
        {"filename": "app.py", "status": "renamed", "previous_filename": "old.py", "patch": ""},
        {"filename": "gone.py", "status": "removed", "patch": "@@ -1 +0,0 @@\n-x"},
        {"filename": "README.md", "status": "modified"},
    ]
    receipt = acquire(tmp_path, FakeGitHub(routes(pull=pull_doc(changed=3), files=files)))
    pull = github_pr.read_pull_request(tmp_path / "out", receipt)
    by_path = {f["path"]: f for f in pull["files"]}
    assert by_path["app.py"]["previous_path"] == "old.py"
    assert by_path["app.py"]["ranges"] == {"added": [], "deleted_before": [], "hunks": []}
    assert by_path["gone.py"]["ranges"]["deleted_before"] == [[0, 0]]
    assert by_path["README.md"]["patch_state"] == "unavailable"


def test_file_list_pagination(tmp_path):
    many = [
        {"filename": f"f{i}.py", "status": "added", "patch": "@@ -0,0 +1 @@\n+x"}
        for i in range(150)
    ]
    source = {f"f{i}.py": b"x\n" for i in range(150)}
    table = routes(pull=pull_doc(changed=150), files=many[:100], body=tarball(source))
    table["https://api.github.com/repos/octo/app/pulls/7/files?per_page=100&page=2"] = many[100:]
    receipt = acquire(tmp_path, FakeGitHub(table))
    assert len(github_pr.read_pull_request(tmp_path / "out", receipt)["files"]) == 150


def test_too_many_files_fails_or_truncates(tmp_path):
    fake = FakeGitHub(routes(pull=pull_doc(changed=2)))
    with pytest.raises(VeriFlowError, match="more files"):
        acquire(tmp_path, fake, cfg=config(max_changed_files=1))
    assert not (tmp_path / "out" / "source.zip").exists()
    assert json.loads((tmp_path / "out" / "acquisition.json").read_text())["state"] == "failed"
    receipt = acquire(
        tmp_path,
        FakeGitHub(routes()),
        cfg=config(max_changed_files=1, on_limit="truncate"),
        name="cut",
    )
    pull = github_pr.read_pull_request(tmp_path / "cut", receipt)
    assert len(pull["files"]) == 1 and pull["truncated"] == ["max_changed_files"]
    assert pull["file_list_complete"] is False


def test_patch_over_limit_fails(tmp_path):
    big = [{"filename": "app.py", "status": "modified", "patch": "@@ -1 +1 @@\n-a\n+" + "b" * 2048}]
    with pytest.raises(VeriFlowError, match="patch exceeds"):
        acquire(
            tmp_path,
            FakeGitHub(routes(pull=pull_doc(changed=1), files=big)),
            cfg=config(max_patch_bytes=1024),
        )


def test_github_lists_fewer_files_than_it_counts(tmp_path):
    receipt = acquire(
        tmp_path, FakeGitHub(routes(pull=pull_doc(changed=4000))), cfg=config(on_limit="truncate")
    )
    pull = github_pr.read_pull_request(tmp_path / "out", receipt)
    assert pull["file_list_complete"] is False


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (Response(404, {}, b""), "not found"),
        (Response(401, {}, b""), "refused the host credential"),
        (
            Response(403, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1700"}, b""),
            "rate limit reached; retry after 1700",
        ),
        (Response(429, {"retry-after": "30"}, b""), "retry after 30"),
        (Response(403, {}, b""), "may not read"),
        (
            Response(301, {"location": "https://api.github.com/repositories/1/pulls/7"}, b""),
            "redirects are refused",
        ),
        (Response(500, {}, b"internal detail"), "HTTP 500"),
    ],
)
def test_api_failures_are_safe_and_publish_nothing(tmp_path, response, message):
    table = routes()
    table["https://api.github.com/repos/octo/app/pulls/7"] = response
    with pytest.raises(VeriFlowError, match=message) as error:
        acquire(tmp_path, FakeGitHub(table))
    assert "internal detail" not in str(error.value) and TOKEN not in str(error.value)
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == ["acquisition.json"]


@pytest.mark.parametrize(
    "location",
    [
        "https://evil.example/octo/app.tar.gz",
        "http://codeload.github.com/octo/app.tar.gz",
        "https://user@codeload.github.com/octo/app.tar.gz",
        "https://codeload.github.com:444/octo/app.tar.gz",
    ],
)
def test_archive_redirect_to_other_host_is_refused(tmp_path, location):
    table = routes()
    table[f"https://api.github.com/repos/octo/app/tarball/{HEAD}"] = Response(
        302, {"location": location}, b""
    )
    fake = FakeGitHub(table)
    with pytest.raises(VeriFlowError, match="not allowed"):
        acquire(tmp_path, fake)
    assert all(not url.startswith(location) for url, _ in fake.calls)


def test_archive_download_never_sends_the_token(tmp_path):
    fake = FakeGitHub(routes())
    acquire(tmp_path, fake)
    archive_headers = [h for url, h in fake.calls if url.startswith("https://codeload.")]
    assert archive_headers == [{"User-Agent": "veriflow-pr-scan"}]


def test_moving_head_is_refused(tmp_path):
    table = routes()
    table["https://api.github.com/repos/octo/app/pulls/7"] = Seq(
        [pull_doc(), pull_doc(head="c" * 40)]
    )
    with pytest.raises(VeriFlowError, match="head changed"):
        acquire(tmp_path, FakeGitHub(table))


def test_archive_without_a_changed_file_is_refused(tmp_path):
    body = tarball({"README.md": b"x\n"})
    with pytest.raises(VeriFlowError, match="does not contain a changed"):
        acquire(tmp_path, FakeGitHub(routes(body=body)))


def test_links_large_files_and_lfs_are_omitted(tmp_path):
    source = {
        **SOURCE,
        "big.bin": b"x" * 4096,
        "model.bin": b"version https://git-lfs.github.com/spec/v1\noid sha256:abc\n",
    }
    fifo = tarfile.TarInfo("octo-app-aaaaaaa/pipe")
    fifo.type = tarfile.FIFOTYPE
    body = tarball(source, links=[("link.py", "app.py")], extra=[(fifo, None)])
    receipt = acquire(tmp_path, FakeGitHub(routes(body=body)), cfg=config(max_file_bytes=1024))
    assert {(o["path"], o["reason"]) for o in receipt["omissions"]} == {
        ("big.bin", "file_too_large"),
        ("model.bin", "git_lfs_pointer"),
        ("link.py", "link"),
        ("pipe", "special_file"),
    }
    assert receipt["omitted_files"] == 4 and receipt["source_files"] == 3


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (lambda: tarball({**SOURCE, "App.py": b"x"}), "differ only in case"),
        (lambda: tarball({**SOURCE, "../escape.py": b"x"}), "unsupported path"),
        (lambda: tarball({**SOURCE, ".git/config": b"x"}), "unsupported path"),
        (lambda: b"not a tarball", "not a readable gzip TAR"),
    ],
)
def test_unsafe_archives_are_refused(tmp_path, body, message):
    with pytest.raises(VeriFlowError, match=message):
        acquire(tmp_path, FakeGitHub(routes(body=body())))
    assert not (tmp_path / "out" / "input.csv").exists()


def test_two_top_directories_are_refused(tmp_path):
    info = tarfile.TarInfo("other-top/app.py")
    body = tarball(SOURCE, extra=[(info, b"")])
    with pytest.raises(VeriFlowError, match="unexpected layout"):
        acquire(tmp_path, FakeGitHub(routes(body=body)))


def test_archive_and_member_limits(tmp_path):
    noise = tarball({**SOURCE, "noise.bin": os.urandom(4096)})
    with pytest.raises(VeriFlowError, match="archive exceeds"):
        acquire(
            tmp_path, FakeGitHub(routes(body=noise)), cfg=config(max_archive_bytes=1024), name="a"
        )
    with pytest.raises(VeriFlowError, match="source file or byte limit"):
        acquire(tmp_path, FakeGitHub(routes()), cfg=config(max_files=2), name="b")
    with pytest.raises(VeriFlowError, match="member or expansion"):
        acquire(tmp_path, FakeGitHub(routes()), cfg=config(max_members=2), name="c")


def test_existing_output_is_never_replaced(tmp_path):
    (tmp_path / "out").mkdir()
    with pytest.raises(VeriFlowError, match="already exists"):
        acquire(tmp_path, FakeGitHub(routes()))


@pytest.mark.parametrize("field", ["inventory_sha256", "source_files"])
def test_tampered_receipt_is_not_bound(tmp_path, store, field):
    acquire(tmp_path, FakeGitHub(routes()))
    output = tmp_path / "out"
    path = output / "acquisition.json"
    receipt = json.loads(path.read_text())
    receipt[field] = "c" * 64 if field == "inventory_sha256" else 2
    path.write_text(json.dumps(receipt, indent=2))
    import csv
    import hashlib

    with (output / "input.csv").open() as source:
        rows = list(csv.DictReader(source))
    rows[0]["acquisition_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    with (output / "input.csv").open("w", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    batch = submit(store, output / "input.csv", output, "tampered")
    result = process(store, ArtifactStore(store.root), batch)
    assert result["items"][0]["state"] == "failed"


def test_cli_refuses_unknown_host_without_network(tmp_path):
    path = tmp_path / "pr-scan.json"
    path.write_text(config().model_dump_json())
    result = CliRunner().invoke(
        app,
        [
            "acquire-pr",
            "https://gitlab.com/octo/app/pull/7",
            str(tmp_path / "out"),
            "--config",
            str(path),
        ],
    )
    assert result.exit_code == 1
    assert "not configured" in result.stderr and not (tmp_path / "out").exists()


@pytest.mark.skipif(
    not (os.environ.get("VERIFLOW_PR_LIVE_CONFIG") and os.environ.get("VERIFLOW_PR_LIVE_URL")),
    reason="Live GitHub test needs VERIFLOW_PR_LIVE_CONFIG and VERIFLOW_PR_LIVE_URL",
)
def test_live_pull_request_acquisition(tmp_path, store):
    receipt = acquire_pull(
        os.environ["VERIFLOW_PR_LIVE_URL"],
        read_config(os.environ["VERIFLOW_PR_LIVE_CONFIG"]),
        tmp_path / "live",
    )
    batch = submit(store, tmp_path / "live" / "input.csv", tmp_path / "live", "live")
    assert process(store, ArtifactStore(store.root), batch)["items"][0]["state"] == "snapshotted"
    assert receipt["state"] == "acquired"


def test_http_client_ignores_environment_proxy_and_refuses_plain_http(monkeypatch):
    import urllib.request

    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    client = github_pr.HttpClient()
    proxies = [h for h in client.opener.handlers if isinstance(h, urllib.request.ProxyHandler)]
    # An empty map registers no proxy opener, and it replaces urllib's environment default.
    assert proxies == []
    assert any(isinstance(h, github_pr.NoRedirect) for h in client.opener.handlers)
    explicit = github_pr.HttpClient(proxy="http://proxy.corp.example:3128")
    assert [
        h.proxies for h in explicit.opener.handlers if isinstance(h, urllib.request.ProxyHandler)
    ] == [{"https": "http://proxy.corp.example:3128"}]
    with pytest.raises(VeriFlowError, match="HTTPS URLs only"):
        client.get("http://github.com/x", {}, 10, 1)
