"""Command interface. Exit 0 = gate passed, 1 = new blocking findings, 2 = invalid run."""

from __future__ import annotations

import argparse
from importlib.util import find_spec
import json
import re
import sys
import unicodedata
from pathlib import Path

from . import __version__, licensing, sarif
from .baseline import POLICIES, SEVERITIES
from .evidence import build
from .util import atomic, regular, require, sha


def parser():
    p = argparse.ArgumentParser(
        prog="openaudit", description="Static Python review, without running the target."
    )
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument(
        "--license-status", action="store_true",
        help="Show the verified offline tier and installed edition without identifiers",
    )
    p.add_argument("target", type=Path, nargs="?", default=Path("."))
    p.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p.add_argument(
        "-o", "--output", type=Path, help="Write the chosen format here instead of stdout"
    )
    p.add_argument("--json", type=Path, metavar="FILE", help="Also save full JSON evidence")
    p.add_argument("--sarif", type=Path, metavar="FILE", help="Also save SARIF 2.1.0")
    p.add_argument("--report-html", type=Path, metavar="FILE", help="Pro evidence pack")
    p.add_argument("--report-md", type=Path, metavar="FILE", help="Pro Markdown evidence")
    p.add_argument("--baseline", type=Path, help="Prior OpenAudit JSON or SARIF inventory")
    p.add_argument("--sla-policy", choices=tuple(POLICIES), default="drata")
    p.add_argument(
        "--fail-on", choices=SEVERITIES, default="low", help="Lowest new severity that fails CI"
    )
    p.add_argument("--repository")
    p.add_argument("--branch")
    p.add_argument("--commit", help="Full commit ID, recorded as declared")
    p.add_argument("--ci-run-id")
    p.add_argument("--pr-number")
    p.add_argument(
        "--verify", type=Path, metavar="FILE", help="Check exact bytes against FILE.sha256, no scan"
    )
    return p


def verify_report(path: Path) -> str:
    side = regular(Path(str(path) + ".sha256"), 4096).decode("utf-8")
    expected = side[:64]
    require(
        re.fullmatch(r"[0-9a-f]{64}", expected) is not None
        and side == expected + "  " + path.name + "\n",
        "invalid SHA-256 sidecar",
    )
    require(sha(regular(path, 128 * 1024 * 1024)) == expected, "report digest mismatch")
    return expected


def as_text(doc: dict) -> str:
    lines = []
    for item in doc["findings"]:
        if not item["suppressed"]:
            lines.append("{path}:{line}  {rule}  {severity}  {state}  {detail}".format(**item))
    g = doc["summary"]
    lines.append(
        f"OpenAudit {doc['scan']['edition']} | {doc['scan']['file_count']} files | "
        f"{g['new']} new | {g['open']} open | {g['fixed']} fixed | "
        f"{g['suppressed']} suppressed | gate {'failed' if g['exit_code'] else 'passed'}"
    )
    return "\n".join(lines) + "\n"


def validate_outputs(requests: list[tuple[Path, str]], prior: Path | None) -> None:
    seen = set()
    if prior:
        seen.update(
            unicodedata.normalize("NFC", str(item.resolve())).casefold()
            for item in (prior, Path(str(prior) + ".sha256"))
        )
    for path, _ in requests:
        require(
            path.name.isprintable()
            and path.suffix.lower()
            not in {".py", ".pyc", ".pyo", ".key", ".pem", ".toml", ".yaml", ".yml", ".env"}
            and not path.name.startswith("."),
            "unsafe report filename",
        )
        for parent in path.absolute().parents:
            system_alias = (
                sys.platform == "darwin"
                and str(parent) in {"/tmp", "/var", "/etc"}
                and parent.resolve() == Path("/private") / parent.name
            )
            require(not parent.is_symlink() or system_alias, "linked report directory refused")
        for item in (path, Path(str(path) + ".sha256")):
            dest = item.resolve()
            normalized = unicodedata.normalize("NFC", str(dest)).casefold()
            require(
                not item.is_symlink() and normalized not in seen,
                "duplicate, linked or input report path",
            )
            require(
                ".git" not in normalized.split("/")
                and not (dest.exists() and (not dest.is_file() or dest.stat().st_nlink != 1)),
                "unsafe report destination",
            )
            seen.add(normalized)


def render(format: str, doc: dict, key: licensing.License) -> str:
    if format == "text":
        return as_text(doc)
    if format in {"html", "md"}:
        from .report_soc2 import report

        return report(doc, format, key)
    payload = doc if format == "json" else sarif.export(doc)
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"


def run(args) -> int:
    if args.verify:
        print("Verified SHA-256", verify_report(args.verify))
        return 0
    key = licensing.current()
    paid = all(find_spec(name) is not None for name in (
        "openaudit.rules.pro_ai_framework", "openaudit.report_soc2"
    ))
    if args.license_status:
        print(json.dumps({
            "tier": key.tier, "valid": key.pro, "paid_modules": paid,
            "expires_at": key.expires_at,
        }, sort_keys=True))
        return 0
    if key.pro and not paid:
        print("Valid license. Install the matching Pro build to use paid checks.", file=sys.stderr)
        return 2
    if not key.pro:
        print(licensing.NOTE, file=sys.stderr)
    requests = [(args.output, args.format), (args.json, "json"), (args.sarif, "sarif")]
    if key.pro:
        requests += [(args.report_html, "html"), (args.report_md, "md")]
    requests = [(p, f) for p, f in requests if p is not None]
    validate_outputs(requests, args.baseline)
    doc = build(
        args.target,
        key,
        prior_path=args.baseline,
        policy=args.sla_policy,
        threshold=args.fail_on,
        context=vars(args),
    )
    data = {fmt: render(fmt, doc, key) for fmt in {args.format, *[f for _, f in requests]}}
    for path, fmt in requests:
        encoded = data[fmt].encode("utf-8")
        atomic(path, encoded)
        atomic(Path(str(path) + ".sha256"), f"{sha(encoded)}  {path.name}\n".encode())
    if args.output is None:
        sys.stdout.write(data[args.format])
    return doc["summary"]["exit_code"]


def main(argv=None) -> int:
    tokens = list(argv if argv is not None else sys.argv[1:])
    if tokens[:1] == ["scan"]:
        tokens = tokens[1:]
    args = parser().parse_args(tokens)
    try:
        return run(args)
    except (OSError, ValueError, RecursionError, OverflowError, RuntimeError) as exc:
        print("OpenAudit scan incomplete —", str(exc).replace("\n", " ")[:400], file=sys.stderr)
        return 2
