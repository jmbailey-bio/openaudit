"""Suppression text is review data, never executable input."""

from __future__ import annotations

import io
import re
import shlex
import tokenize
from datetime import date

DIRECTIVE = re.compile(r"^#\s*(nosec\b|openaudit\s*:\s*ignore\b)(.*)$", re.IGNORECASE)
RULE_ID = re.compile(r"(?:OA-[A-Z]{2,8}-\d{3}|B\d{3}|S\d{3})$", re.IGNORECASE)
FIELD = re.compile(r"[A-Za-z0-9@._:/+-]{1,96}$")


def _entry(path: str, line: int, marker: str, tail: str, today: date) -> dict:
    result = {
        "path": path,
        "line": line,
        "kind": "nosec" if marker.lower() == "nosec" else "openaudit: ignore",
        "rules": [],
        "ticket": "",
        "owner": "",
        "expires": "",
        "reason": "",
        "flags": [],
        "matched": [],
        "applies": True,
    }
    flags = result["flags"]
    try:
        raw = tail.lstrip(": ").strip()
        prefix, marker_end, rest = raw.partition("]")
        if raw.startswith("["):
            if not marker_end or not prefix[1:].strip() or (rest and not rest[0].isspace()):
                flags.append("malformed")
            raw = prefix[1:] + " " + rest
        if raw and raw.strip(" ,#-") == "":
            flags.append("malformed")
        parts = shlex.split(raw, posix=True)
    except ValueError:
        parts = []
        flags.append("malformed")
    for part in parts:
        if part in {"--", "-", "#", ","}:
            continue
        if "=" in part:
            key, _, value = part.partition("=")
            if (
                key not in ("ticket", "owner", "expires", "reason")
                or result[key]
                or not value
                or (key == "reason" and (len(value) > 240 or not value.isprintable()))
                or (key != "reason" and not FIELD.fullmatch(value))
            ):
                flags.append("malformed")
            else:
                result[key] = value
        else:
            for code in part.strip(",").split(","):
                if not RULE_ID.fullmatch(code):
                    flags.append("malformed")
                else:
                    result["rules"].append(code.upper())
    result["rules"] = sorted(set(result["rules"]))
    if not all(result[k] for k in ("ticket", "owner", "expires")):
        flags.append("undocumented")
    if result["expires"]:
        try:
            end = date.fromisoformat(result["expires"])
            if end.isoformat() != result["expires"]:
                raise ValueError
            flags.append("expired" if end <= today else "unexpired")
        except ValueError:
            flags.append("invalid expiry")
    else:
        flags.append("no expiry")
    result["flags"] = sorted(set(flags))
    result["applies"] = not set(result["flags"]).intersection(
        {"malformed", "invalid expiry", "expired"}
    )
    return result


def register(source: str, path: str, findings: list[dict], today: date) -> list[dict]:
    """Only real inline comments on a statement boundary may suppress a result."""
    rows = []
    for tok in tokenize.generate_tokens(io.StringIO(source).readline):
        if tok.type != tokenize.COMMENT:
            continue
        directive = DIRECTIVE.fullmatch(tok.string)
        if not directive:
            continue
        row = _entry(path, tok.start[0], *directive.groups(), today)
        if not tok.line[: tok.start[1]].strip():
            row["applies"] = False
            row["flags"].append("standalone")
        rows.append(row)
    lines = {row["line"]: row for row in rows}
    for hit in findings:
        hit["suppressed"] = False
        for line in sorted({hit["line"], hit["end_line"]}):
            entry = lines.get(line)
            if entry and (not entry["rules"] or hit["rule"] in entry["rules"]):
                entry["matched"].append(hit["rule"])
                if entry["applies"]:
                    hit["suppressed"] = True
                    hit["exception_line"] = line
    for row in rows:
        row["matched"] = sorted(set(row["matched"]))
        if not row["matched"]:
            row["applies"] = False
            row["flags"].append("unmatched")
    return rows
