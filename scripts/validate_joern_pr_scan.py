"""Native PR-scan acceptance over Java fixtures with a local fake GitHub; replay triage only."""

import argparse
import io
import json
import tarfile
from pathlib import Path

from veriflow.csv_pipeline import PipelineOptions
from veriflow.github_pr import Response
from veriflow.models import ModelConfig, ReplayAdapter
from veriflow.persistence import Store
from veriflow.pr_scan import scan_pull_request
from veriflow.pr_scan_config import PrScanConfig

HEAD = "a" * 40
API = "https://api.github.com/repos/octo/app"
ARCHIVE = "https://codeload.github.com/octo/app/tar.gz/x"
TOKEN = {"VERIFLOW_FIXTURE_PAT": "ghp_FixtureTokenValue0123456789"}
CONTROLLER = {
    "filename": "LookupController.java",
    "status": "modified",
    "patch": "@@ -5,1 +5,1 @@\n-old\n+new",
}
OTHER = {"filename": "Other.java", "status": "added", "patch": "@@ -0,0 +1 @@\n+class Other {}"}
REPLY = {
    "status": "completed",
    "decision": {
        "verdict": "needs_review",
        "rationale": "Replay fixture rationale citing E1",
        "evidence_ids": ["E1"],
        "counterevidence": "",
    },
    "usage": {"input_tokens": 100, "output_tokens": 20},
}


class FixtureGitHub:
    """Answers the four documented requests of one pull request; never uses the network."""

    def __init__(self, files, source):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
            for path, data in source.items():
                info = tarfile.TarInfo(f"octo-app-aaaaaaa/{path}")
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        pull = {
            "head": {"sha": HEAD, "repo": {"full_name": "octo/app"}},
            "base": {"sha": "b" * 40, "ref": "main", "repo": {"full_name": "octo/app"}},
            "state": "open",
            "changed_files": len(files),
        }
        self.routes = {
            f"{API}/pulls/7": json.dumps(pull).encode(),
            f"{API}/pulls/7/files?per_page=100&page=1": json.dumps(files).encode(),
            ARCHIVE: buffer.getvalue(),
        }

    def get(self, url, headers, limit, timeout):
        return Response(200, {}, self.routes[url])

    def download(self, url, headers, target, limit, timeout):
        if url == f"{API}/tarball/{HEAD}":
            return Response(302, {"location": ARCHIVE}, b"")
        Path(target).write_bytes(self.routes[url])
        return Response(200, {}, b"")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--joern-home", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=False)
    fixtures = Path(__file__).resolve().parents[1] / "tests/fixtures/joern-java"
    vulnerable = {p.name: p.read_bytes() for p in (fixtures / "vulnerable").glob("*.java")}
    fixed = {p.name: p.read_bytes() for p in (fixtures / "fixed").glob("*.java")}
    (root / "reply.json").write_text(json.dumps(REPLY))
    config = PrScanConfig.model_validate_json(
        json.dumps(
            {
                "schema_version": "1",
                "default_cwes": ["CWE-89"],
                "hosts": [
                    {
                        "web_host": "github.com",
                        "token_env": "VERIFLOW_FIXTURE_PAT",
                        "classification": "synthetic",
                    }
                ],
            }
        )
    )
    options = PipelineOptions(
        config=ModelConfig(provider="replay", model="fixture"),
        adapter=ReplayAdapter(root / "reply.json"),
        joern_home=args.joern_home,
        triage_concurrency=2,
    )
    cases = [
        ("in-diff", [CONTROLLER], vulnerable, {}, "completed", ["in_diff"], 1),
        (
            "outside-diff",
            [OTHER],
            {**vulnerable, "Other.java": b"class Other {}\n"},
            {},
            "completed",
            ["outside_diff"],
            0,
        ),
        ("fixed", [CONTROLLER], fixed, {}, "completed", [], 0),
        (
            "batched-profiles",
            [CONTROLLER],
            vulnerable,
            {"cwes": ["CWE-89", "CWE-22", "CWE-918"], "cwe_mode": "replace"},
            "completed",
            ["in_diff"],
            1,
        ),
        (
            "unsupported-only",
            [CONTROLLER],
            vulnerable,
            {"cwes": ["CWE-1336"], "cwe_mode": "replace"},
            "no_supported_cwe",
            [],
            0,
        ),
    ]
    store = Store(root / "state")
    store.initialize()
    results = []
    try:
        for name, files, source, request, state, relevance, triaged in cases:
            result = scan_pull_request(
                store,
                "https://github.com/octo/app/pull/7",
                config,
                options,
                root / name,
                client=FixtureGitHub(files, source),
                environ=TOKEN,
                **request,
            )
            seen = [c["relevance"] for c in result["candidates"]]
            models = [c for c in result["candidates"] if c["triage"].get("source") == "model"]
            passed = (
                result["state"] == state
                and seen == relevance
                and len(models) == triaged
                and result["security_verdict"] == "not_adjudicated"
            )
            if name == "batched-profiles":
                # Three profiles, one shared CPG, and one batch JVM for the second and third.
                stages = [stage["name"] for stage in result["stages"]]
                passed = passed and len(result["profiles"]) == 3 and "batch java" in stages
            results.append(
                dict(
                    name=name,
                    passed=passed,
                    state=result["state"],
                    relevance=seen,
                    triaged=len(models),
                    failure=result.get("failure"),
                    seconds=result["duration_seconds"],
                    timing=result.get("timing"),
                )
            )
            (root / "case-results.json").write_text(json.dumps(results, indent=2))
    finally:
        store.close()
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
