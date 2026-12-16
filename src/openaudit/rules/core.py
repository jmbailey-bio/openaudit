"""Apache-2.0 Free Core. These checks do not require any paid entitlement."""

import ast
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Rule:
    code: str
    name: str
    severity: str
    cwe: str
    owasp: str
    guidance: str


RULES = (
    Rule(
        "OA-PY-001",
        "Dynamic Python expression",
        "high",
        "CWE-94",
        "A05:2025",
        "Replace expression execution with typed input parsing.",
    ),
    Rule(
        "OA-PY-002",
        "Temporary filename without atomic creation",
        "low",
        "CWE-377",
        "A06:2025",
        "Use NamedTemporaryFile or TemporaryDirectory with an explicit lifetime.",
    ),
)


def check(scan, node: ast.Call, name: str, pro: bool) -> None:
    if name in {"eval", "exec", "builtins.eval", "builtins.exec"} and node.args:
        if not isinstance(node.args[0], ast.Constant) and not (
            pro and "model" in scan.facts(node.args[0])
        ):
            scan.emit(node, RULES[0], "Nonconstant expression")
    elif name == "tempfile.mktemp":
        scan.emit(node, RULES[1], "Temporary name created before file")
