"""Build one evidence envelope from explicit local files and declared CI context."""

from __future__ import annotations

import ast
import codecs
import io
import os
import re
import tokenize
from dataclasses import asdict
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from . import __version__, baseline
from .exceptions import register
from .licensing import License
from .scanner import inspect_tree, ruleset
from .util import canonical, regular, require, sha, utc

_SKIP = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    ".tox",
    ".nox",
    "__pycache__",
    "node_modules",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
}
MAX_FILE = 4 * 1024 * 1024
MAX_TOTAL = 256 * 1024 * 1024
MAX_FILES = 20000
_SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", re.IGNORECASE)


def _clean(value: str, field: str) -> str:
    require(
        isinstance(value, str) and 0 < len(value) <= 500 and value.isprintable(), f"invalid {field}"
    )
    return value


def _git_context(root: Path) -> tuple[str | None, str | None]:
    """Read only conventional metadata in this root. Never invoke repository tools."""
    folder = root / ".git"
    if not folder.is_dir() or folder.is_symlink():
        return None, None

    def text(p):
        if str(p.resolve()) != str(p):
            raise ValueError("non-local ref")
        return regular(p, 2 * 1024 * 1024).decode("utf-8").strip()

    branch = None
    try:
        head = text(folder / "HEAD")
        if head.startswith("ref: refs/heads/"):
            ref = head[5:]
            if not re.fullmatch(r"refs/heads/[a-zA-Z0-9_./-]+", ref) or ".." in ref or "//" in ref:
                return None, None
            branch = ref.removeprefix("refs/heads/")
            try:
                head = text(folder / ref)
            except FileNotFoundError:
                refs = text(folder / "packed-refs")
                head = next(
                    (line.split(" ")[0] for line in refs.splitlines() if line.endswith(" " + ref)),
                    "",
                )
        return branch, head.lower() if _SHA.fullmatch(head) else None
    except (OSError, ValueError, RuntimeError):
        return branch, None


def _raise(e):
    raise e


def inventory(target: Path) -> tuple[Path, str, list[tuple[str, Path]]]:
    require(not target.is_symlink(), "target symlink refused")
    root = target.resolve(strict=True)
    if root.is_file():
        require("\\" not in root.name, "ambiguous filename")
        require(root.suffix == ".py", "expected a Python file")
        return root.parent, "file:" + _clean(root.name, "file"), [(_clean(root.name, "file"), root)]
    require(root.is_dir(), "expected a directory")
    sources = []
    for directory, children, files in os.walk(root, followlinks=False, onerror=_raise):
        folder = Path(directory)
        children[:] = sorted(c for c in children if c not in _SKIP)
        require(
            not any((folder / c).is_symlink() for c in children),
            "symlink directory would make scan incomplete",
        )
        for filename in sorted(files):
            if not filename.endswith(".py"):
                continue
            f = folder / filename
            require(f.resolve() == f and f.is_file(), "non-regular source refused")
            rel = f.relative_to(root).as_posix()
            require("\\" not in rel, "ambiguous path separator")
            sources.append((_clean(rel, "source path"), f))
            require(len(sources) <= MAX_FILES, "too many source files")
    require(bool(sources), "no Python files in scope")
    return root, "tree:*.py", sorted(sources)


def metadata(
    root: Path,
    scope: str,
    key: License,
    timestamp: datetime,
    overrides: dict,
    source_count: int,
    rule_hash: str,
) -> dict:
    branch, commit = _git_context(root)
    github_branch = os.environ.get("GITHUB_HEAD_REF") or os.environ.get("GITHUB_REF_NAME")
    repo = overrides.get("repository") or os.environ.get("GITHUB_REPOSITORY") or root.name
    supplied = overrides.get("commit") or os.environ.get("GITHUB_SHA")
    ref = overrides.get("branch") or github_branch or branch
    run = overrides.get("ci_run_id") or os.environ.get("GITHUB_RUN_ID")
    pull = overrides.get("pr_number")
    ghref = os.environ.get("GITHUB_REF", "")
    if not pull and (m := re.fullmatch(r"refs/pull/([0-9]+)/(?:head|merge)", ghref)):
        pull = m[1]
    if pull:
        require(bool(re.fullmatch("[1-9][0-9]{0,11}", str(pull))), "bad pull request number")
    if supplied:
        require(bool(_SHA.fullmatch(supplied)), "commit must be a full hexadecimal Git object ID")
    return {
        "utc": utc(timestamp),
        "version": __version__,
        "ruleset_sha256": rule_hash,
        "repository": _clean(repo, "repository"),
        "branch": _clean(ref, "branch") if ref else None,
        "commit": supplied.lower() if supplied else commit,
        "commit_source": "declared" if supplied else "local HEAD" if commit else "unavailable",
        "scope": scope,
        "file_count": source_count,
        "ci_run_id": _clean(run, "CI run") if run else None,
        "pr_number": str(pull) if pull else None,
        "edition": "pro" if key.pro else "free",
        "excluded_dirs": sorted(_SKIP),
    }


def build(
    target: Path,
    license: License,
    *,
    at: datetime | None = None,
    prior_path: Path | None = None,
    policy: str = "drata",
    threshold: str = "low",
    context: dict | None = None,
) -> dict:
    when = (at or datetime.now(UTC)).replace(microsecond=0)
    require(when.tzinfo is not None, "timezone required")
    when = when.astimezone(UTC)
    root, scope, files = inventory(target)
    checks, rules_hash = ruleset(license)
    scan = metadata(root, scope, license, when, context or {}, len(files), rules_hash)
    base = baseline.load(prior_path, scan) if prior_path else None
    clock = when.date()
    items, exceptions = [], []
    total = 0
    source = sha256()
    for rel, file in files:
        raw = regular(file, MAX_FILE)
        total += len(raw)
        require(total <= MAX_TOTAL, "scope exceeds byte budget")
        source.update(canonical([rel, sha(raw)]))
        try:
            encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
            # Accept text source only. Unknown or non-text encodings fail the scan.
            if codecs.lookup(encoding).name not in {
                "utf-8",
                "utf-8-sig",
                "ascii",
                "iso8859-1",
                "cp1252",
            }:
                raise ValueError("unsupported encoding")
            text = raw.decode(encoding).replace("\r\n", "\n").replace("\r", "\n")
            tree = ast.parse(text, filename=rel)
            hits = inspect_tree(tree, rel, license)
            exceptions.extend(register(text, rel, hits, clock))
            items.extend(hits)
        except (
            SyntaxError,
            UnicodeError,
            LookupError,
            RecursionError,
            tokenize.TokenError,
            ValueError,
        ) as e:
            line = getattr(e, "lineno", None)
            raise ValueError(
                f"cannot analyze {rel} at line {line or '?'} ({type(e).__name__})"
            ) from None
    scan["inventory_sha256"] = source.hexdigest()
    summary, fixed = baseline.comparison(items, base, at=when, policy=policy, threshold=threshold)
    previous = None
    if base:
        previous = {
            "utc": base.scan["utc"],
            "commit": base.scan.get("commit"),
            "file_sha256": base.digest,
            "inventory_sha256": base.scan.get("inventory_sha256"),
        }
    record = {
        "schema": baseline.SCHEMA,
        "scan": scan,
        "baseline": previous,
        "summary": summary,
        "rules": [asdict(r) for r in checks],
        "findings": items,
        "fixed": fixed,
        "exceptions": exceptions,
        "sla_policy": policy,
        "sla_days": baseline.POLICIES[policy].copy(),
    }
    record["digest"] = sha(canonical(record))
    return record
