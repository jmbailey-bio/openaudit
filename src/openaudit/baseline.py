"""Validated, multiplicity-aware comparison of two OpenAudit inventories."""

from __future__ import annotations

import re
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path, PurePosixPath

from .util import canonical, instant, regular, require, sha, strict_json, utc

SCHEMA = "openaudit/1"
SEVERITIES = ("critical", "high", "medium", "low")
POLICIES = {
    "drata": dict(zip(SEVERITIES, (7, 30, 90, 180))),
    "secureframe": dict(zip(SEVERITIES, (30, 30, 60, 90))),
    "strict": dict(zip(SEVERITIES, (1, 15, 60, 90))),
}
IDENTITY = "openauditAst/v1"


@dataclass(frozen=True)
class Baseline:
    scan: dict
    items: list[dict]
    digest: str


def _safe_entry(it: dict, when: datetime) -> dict:
    require(isinstance(it, dict), "baseline finding must be an object")
    rule = it.get("rule")
    key = it.get("fingerprint")
    relpath = it.get("path")
    require(
        type(rule) is str and re.fullmatch("OA-[A-Z]{2,8}-[0-9]{3}", rule) is not None,
        "invalid rule identifier",
    )
    require(type(key) is str and bool(re.fullmatch("[0-9a-f]{64}", key)), "invalid fingerprint")
    require(
        type(relpath) is str
        and bool(relpath)
        and "\\" not in relpath
        and relpath == str(PurePosixPath(relpath))
        and not PurePosixPath(relpath).is_absolute()
        and ".." not in PurePosixPath(relpath).parts,
        "invalid baseline path",
    )
    require(type(it.get("suppressed")) is bool, "unknown suppression status")
    require(instant(it.get("first_seen")) <= when, "future first-seen timestamp")
    return {k: it[k] for k in ("rule", "path", "fingerprint", "first_seen", "suppressed")}


def _read_json(data: dict) -> tuple[dict, list]:
    require(data.get("schema") == SCHEMA, "unsupported baseline format")
    proof = data.get("digest")
    raw = {k: v for k, v in data.items() if k != "digest"}
    require(isinstance(proof, str) and sha(canonical(raw)) == proof, "evidence digest mismatch")
    return data.get("scan"), data.get("findings")


def _read_sarif(data: dict) -> tuple[dict, list]:
    require(
        data.get("version") == "2.1.0"
        and type(data.get("runs")) is list
        and len(data["runs"]) == 1,
        "expected one SARIF 2.1.0 run",
    )
    try:
        run = data["runs"][0]
        require(run["tool"]["driver"]["name"] == "OpenAudit", "expected OpenAudit SARIF")
        entries = []
        meta = run["properties"]["openaudit"]
        require(type(meta) is dict, "invalid OpenAudit run metadata")
        proof = meta.pop("documentSha256", None)
        require(
            type(proof) is str and proof == sha(canonical(data)), "SARIF document digest mismatch"
        )
        require(type(run["results"]) is list, "invalid results")
        for result in run["results"]:
            props = result["properties"]
            entries.append(
                {
                    "rule": result["ruleId"],
                    "path": props["relativePath"],
                    "fingerprint": result["partialFingerprints"][IDENTITY],
                    "first_seen": props["firstSeen"],
                    "suppressed": props["suppressed"],
                }
            )
        require(
            meta["inventorySha256"] == sha(canonical(entries)), "SARIF inventory digest mismatch"
        )
        return meta["scan"], entries
    except (KeyError, IndexError, TypeError) as err:
        raise ValueError("incomplete OpenAudit SARIF") from err


def load(path: Path, scan: dict) -> Baseline:
    raw = regular(path, 64 * 1024 * 1024)
    data = strict_json(raw)
    require(type(data) is dict, "baseline must be an object")
    old, entries = _read_sarif(data) if "runs" in data else _read_json(data)
    require(type(old) is dict and type(entries) is list, "incomplete baseline")
    for key in ("repository", "scope", "edition", "excluded_dirs"):
        require(old.get(key) == scan[key], f"incompatible baseline {key}")
    require(
        type(old.get("ruleset_sha256")) is str and old["ruleset_sha256"] == scan["ruleset_sha256"],
        "ruleset changed. Start a reviewed baseline for this version",
    )
    time = instant(old.get("utc"))
    require(time <= instant(scan["utc"]), "baseline is newer than scan")
    return Baseline(old, [_safe_entry(it, time) for it in entries], sha(raw))


def comparison(
    items: list[dict], prior: Baseline | None, *, at: datetime, policy: str, threshold: str
) -> tuple[dict, list[dict]]:
    """Pair like-for-like first so a waiver never gets counted as a repair."""
    require(policy in POLICIES and threshold in SEVERITIES, "invalid gate configuration")
    remaining = defaultdict(deque)
    keys = ("rule", "path", "fingerprint")

    def indexed(item):
        return tuple(item[k] for k in keys)

    for old in prior.items if prior else ():
        remaining[(indexed(old), old["suppressed"])].append(old)
    matched = {}
    for same_status in (True, False):
        for index, item in enumerate(items):
            if index in matched:
                continue
            status = item["suppressed"] if same_status else not item["suppressed"]
            bucket = remaining.get((indexed(item), status))
            if bucket:
                matched[index] = bucket.popleft()
    counts = Counter()
    severities = Counter()
    for index, item in enumerate(items):
        old = matched.get(index)
        start = instant(old["first_seen"]) if old else at
        item["first_seen"] = utc(start)
        require(start <= at, "invalid finding history")
        due = start + timedelta(days=POLICIES[policy][item["severity"]])
        item["due"] = utc(due)
        item["overdue"] = at >= due
        if item["suppressed"]:
            item["state"] = "suppressed"
            counts["suppressed"] += 1
            if old and not old["suppressed"]:
                counts["newly_suppressed"] += 1
            continue
        counts["open"] += 1
        severities[item["severity"]] += 1
        changed = not old or old["suppressed"]
        item["state"] = "new" if changed else "existing"
        counts[item["state"]] += 1
        if item["overdue"]:
            counts["overdue"] += 1
        if changed and SEVERITIES.index(item["severity"]) <= SEVERITIES.index(threshold):
            counts["blocking"] += 1
    fixed = sorted(
        [v for (_, suppressed), rows in remaining.items() if not suppressed for v in rows],
        key=lambda v: (v["path"], v["rule"], v["fingerprint"]),
    )
    summary = {
        key: counts[key]
        for key in (
            "new",
            "existing",
            "open",
            "suppressed",
            "newly_suppressed",
            "overdue",
            "blocking",
        )
    }
    summary.update(
        fixed=len(fixed),
        severity={k: severities[k] for k in SEVERITIES},
        threshold=threshold,
        exit_code=int(bool(counts["blocking"])),
    )
    return summary, fixed
