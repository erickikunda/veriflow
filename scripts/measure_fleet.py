"""Measure the local CSV pipeline over a fleet benchmark manifest; runs on the host."""

import argparse
import json
import sys
from pathlib import Path

from veriflow.domain import VeriFlowError
from veriflow.fleet.measurement import measure, remove_state


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="Must not exist yet")
    parser.add_argument("--input-root", type=Path, required=True)
    parser.add_argument("--joern-home", type=Path, required=True)
    parser.add_argument("--no-warm", action="store_true", help="Only the cold run per repository")
    parser.add_argument("--timeout-seconds", type=int, default=7200)
    parser.add_argument("--sample-seconds", type=float, default=5.0)
    parser.add_argument("--target-per-day", type=int, default=1000)
    parser.add_argument(
        "--deadline-hours", type=float, action="append", help="Repeat for several windows"
    )
    parser.add_argument(
        "--remove-state", action="store_true", help="Delete state directories (CPGs) afterwards"
    )
    args = parser.parse_args()
    if args.timeout_seconds < 1 or args.sample_seconds <= 0 or args.target_per_day < 1:
        parser.error("timeout, sample interval and target must be positive")
    if any(hours <= 0 or hours > 24 for hours in args.deadline_hours or []):
        parser.error("--deadline-hours must be in (0, 24]")
    try:
        doc = measure(
            args.manifest,
            args.input_root,
            args.output,
            args.joern_home,
            warm=not args.no_warm,
            timeout_seconds=args.timeout_seconds,
            sample_seconds=args.sample_seconds,
            target_per_day=args.target_per_day,
            deadline_hours=tuple(args.deadline_hours or [24.0]),
        )
    except VeriFlowError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1
    if args.remove_state:
        remove_state(args.output)
    states = {}
    for record in doc["records"]:
        states[record["state"]] = states.get(record["state"], 0) + 1
    print(
        json.dumps(
            {
                "measurements": str(args.output / "measurements.json"),
                "records": states,
                "capacity_estimate": doc["capacity_estimate"]["concurrent_workers"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
