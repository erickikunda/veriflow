"""Effective PR-scan CWE sets and their scan routes; a route is not coverage of a CWE."""

import json
import re
from dataclasses import dataclass
from functools import cache
from importlib.resources import files

from veriflow import joern_profiles
from veriflow.domain import VeriFlowError
from veriflow.llm_discovery import DISCOVERY_SUFFIXES

MODES = ("add", "replace")
MAX_CWES = 64
MAX_INPUT_CHARS = 16
INPUT = re.compile(r"(?:cwe-?)?0*([1-9][0-9]{0,4})", re.IGNORECASE)
CANONICAL = re.compile(r"CWE-[1-9][0-9]{0,4}")
SCOPE = "A scan route selects candidates; it neither covers nor excludes a weakness."


@dataclass(frozen=True)
class Entry:
    id: str
    name: str
    llm_discovery: bool
    markers: tuple[str, ...] = ()


def normalize(value, field="cwes", position=None):
    """`89`, `cwe-89` and `CWE-089` become `CWE-89`; the error names the field, not the value."""
    where = field if position is None else f"{field}[{position}]"
    if not isinstance(value, str) or len(value) > MAX_INPUT_CHARS:
        raise VeriFlowError(f"Malformed CWE identifier in {where}")
    match = INPUT.fullmatch(value.strip())
    if match is None:
        raise VeriFlowError(f"Malformed CWE identifier in {where}")
    return f"CWE-{match.group(1)}"


def normalize_all(values, field):
    if values is None:
        return []
    if not isinstance(values, list | tuple):
        raise VeriFlowError(f"{field} must be a list of CWE identifiers")
    if len(values) > MAX_CWES:
        raise VeriFlowError(f"{field} accepts at most {MAX_CWES} CWE identifiers")
    return ordered({normalize(value, field, index) for index, value in enumerate(values)})


def ordered(cwes):
    return sorted(cwes, key=lambda cwe: int(cwe[4:]))


@cache
def packaged():
    """The packaged CWE entries by ID; deterministic routes come from the profile catalog."""
    raw = files("veriflow").joinpath("profiles/pr-scan-cwes.json").read_text()
    try:
        document = json.loads(raw)
        if document["schema_version"] != "1" or not isinstance(document["cwes"], list):
            raise ValueError
        entries = {}
        for item in document["cwes"]:
            if (
                not {"id", "name", "llm_discovery"}
                <= set(item)
                <= {
                    "id",
                    "name",
                    "llm_discovery",
                    "markers",
                }
            ):
                raise ValueError
            markers = item.get("markers", [])
            if not isinstance(markers, list) or len(markers) > 32:
                raise ValueError
            if any(not isinstance(m, str) or not 2 <= len(m) <= 40 for m in markers):
                raise ValueError
            if not isinstance(item["id"], str) or not CANONICAL.fullmatch(item["id"]):
                raise ValueError
            if not isinstance(item["name"], str) or not item["name"]:
                raise ValueError
            if type(item["llm_discovery"]) is not bool or item["id"] in entries:
                raise ValueError
            entries[item["id"]] = Entry(
                item["id"], item["name"], item["llm_discovery"], tuple(m.lower() for m in markers)
            )
    except (ValueError, KeyError, TypeError):
        raise VeriFlowError("Malformed packaged PR-scan CWE catalog") from None
    return entries


def markers(cwes):
    """CWE -> lowercase markers for the diff prefilter; a CWE with none always counts."""
    entries = packaged()
    return {cwe: entries[cwe].markers if cwe in entries else () for cwe in cwes}


def resolve(defaults, requested=None, mode="add"):
    """The effective CWE set: defaults plus requested (`add`) or requested only (`replace`)."""
    if mode not in MODES:
        raise VeriFlowError("cwe_mode must be add or replace")
    default = normalize_all(defaults, "default_cwes")
    asked = normalize_all(requested, "cwes")
    if mode == "replace" and not asked:
        raise VeriFlowError("cwes must name at least one CWE when cwe_mode is replace")
    effective = ordered(set(asked) | (set(default) if mode == "add" else set()))
    if len(effective) > MAX_CWES:
        raise VeriFlowError(f"The effective CWE set exceeds {MAX_CWES} identifiers")
    return {"default": default, "requested": asked, "mode": mode, "effective": effective}


def routes(store=None):
    """CWE -> language -> deterministic profile routes from the effective profile catalog."""
    table = {}
    for binding in joern_profiles.catalog(store).bindings:
        for cwe in binding.cwe_scope or ():
            table.setdefault(cwe, {}).setdefault(binding.language, []).append(
                {"profile": binding.name, "source": binding.source, "selection": binding.selection}
            )
    return table


def _status(deterministic, llm):
    if deterministic and llm:
        return "deterministic_and_llm"
    if deterministic:
        return "deterministic_only"
    return "llm_only" if llm else "unsupported"


def support(effective, languages, store=None):
    """One row per CWE and changed language; `unsupported_cwes` have no route in any of them.

    `languages` holds the languages of changed source files. With none, each CWE gets one
    `no_changed_source` row and none is called unsupported: nothing was there to scan.
    """
    entries, table = packaged(), routes(store)
    changed = sorted(set(languages))
    rows, unsupported = [], []
    for cwe in effective:
        entry = entries.get(cwe)
        if not changed:
            rows.append(
                {"cwe": cwe, "language": None, "status": "no_changed_source", "profiles": []}
            )
            continue
        cwe_rows = []
        for language in changed:
            profiles = table.get(cwe, {}).get(language, [])
            llm = entry is not None and entry.llm_discovery and language in DISCOVERY_SUFFIXES
            row = {
                "cwe": cwe,
                "language": language,
                "status": _status(profiles, llm),
                "profiles": profiles,
            }
            if row["status"] == "unsupported":
                row["reason"] = (
                    "cwe_not_in_catalog"
                    if entry is None and cwe not in table
                    else "no_route_for_language"
                )
            cwe_rows.append(row)
        rows.extend(cwe_rows)
        if all(row["status"] == "unsupported" for row in cwe_rows):
            unsupported.append(cwe)
    return {
        "languages": changed,
        "support": rows,
        "unsupported_cwes": unsupported,
        "supported_cwes": [cwe for cwe in effective if cwe not in unsupported] if changed else [],
        "scope": SCOPE,
    }


def catalog_summary(store=None):
    """Every CWE with a route: its name, LLM languages and deterministic profiles."""
    entries, table = packaged(), routes(store)
    known = ordered(set(entries) | set(table))
    return {
        "schema_version": "1",
        "report_kind": "pr_scan_cwe_catalog",
        "cwes": [
            {
                "id": cwe,
                "name": entries[cwe].name if cwe in entries else None,
                "llm_discovery_languages": sorted(DISCOVERY_SUFFIXES)
                if cwe in entries and entries[cwe].llm_discovery
                else [],
                "deterministic": [
                    {"language": language, **route}
                    for language, items in sorted(table.get(cwe, {}).items())
                    for route in items
                ],
            }
            for cwe in known
        ],
        "scope": SCOPE,
    }
