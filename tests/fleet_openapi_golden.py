"""Golden capture of the fleet v1 OpenAPI contract; review the diff after --write."""

import json
import sys
from pathlib import Path

from veriflow.fleet.schemas import openapi

GOLDEN = Path(__file__).parent / "fixtures" / "fleet" / "openapi-v1.json"


def render():
    return json.dumps(openapi(), indent=2, sort_keys=True) + "\n"


if __name__ == "__main__":
    if sys.argv[1:] == ["--write"]:
        GOLDEN.write_text(render())
    else:
        sys.exit(0 if GOLDEN.read_text() == render() else 1)
