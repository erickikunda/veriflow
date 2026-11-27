"""Golden capture of the PR-scan v1 OpenAPI contract; review the diff after --write."""

import json
import sys
from pathlib import Path

from veriflow.pr_scan_api import create_app

GOLDEN = Path(__file__).parent / "fixtures" / "pr-scan-openapi-v1.json"


def render(app=None):
    # The contract does not depend on a running service.
    return json.dumps((app or create_app(None)).openapi(), indent=2, sort_keys=True) + "\n"


if __name__ == "__main__":
    if sys.argv[1:] == ["--write"]:
        GOLDEN.write_text(render())
    else:
        sys.exit(0 if GOLDEN.read_text() == render() else 1)
