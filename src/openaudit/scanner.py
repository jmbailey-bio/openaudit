"""Single-file facts from Python syntax. Scanned files are data, never modules."""

from __future__ import annotations

import ast
import re
from hashlib import sha256
from pathlib import Path

from .licensing import License
from .rules import core
from .util import canonical, sha

_MODEL_NAME = re.compile(
    r"^(?:llm|gpt|model|chatbot|agent|ai|chat|completion)s?[_]?(?:response|reply|output|result|text|content|answer|message|command|code)(?:_|$)",
    re.IGNORECASE,
)
_MODEL_API = re.compile(
    r"(?:^|\.)(?:(?:chat\.)?completions\.create|messages\.create|responses\.create|"
    r"(?:llm|model|agent|ai|chat|chatbot|client)\.(?:invoke|ainvoke|run|generate|generate_content|predict)|"
    r"llm|ask_llm|call_llm|call_agent|generate_response|ask_agent|chatcompletion\.create)$",
    re.IGNORECASE,
)
_SENSITIVE = re.compile(
    r"auth(?!or(?!iz))|token(?!iz)|permission|payment|login|billing|access_check|access_control|password|session_check",
    re.IGNORECASE,
)
_TOOL = re.compile(r"^(?:mcp|tool|tool_handler|handle_tool|run_tool)(?:_|$)|_tool$", re.IGNORECASE)
_PROTECTED = {"allowed", "confined", "resolved", "true", "wildcard", "constant_set", "fixed_map"}


def ruleset(license: License):
    checks = core.RULES
    sources = [Path(__file__), Path(core.__file__)]
    if license.pro:
        from .rules import pro_ai_framework as pro

        checks += pro.enabled(license)
        sources.append(Path(pro.__file__))
    h = sha256()
    for p in sources:
        h.update(canonical([p.name, sha(p.read_bytes())]))
    return checks, h.hexdigest()


def _blocks_exit(body):
    return bool(body) and isinstance(body[-1], (ast.Return, ast.Raise))


class Visitor(ast.NodeVisitor):
    def __init__(self, path: str, license: License):
        self.path = path
        self.tool = self.sensitive = False
        self.aliases: dict[str, str] = {}
        self.env: dict[str, set[str]] = {}
        self.scopes: list[str] = []
        self.hits: list[dict] = []
        self.pro = None
        if license.pro:
            from .rules import pro_ai_framework

            pro_ai_framework.enabled(license)
            self.pro = pro_ai_framework

    def name(self, node) -> str:
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            return self.name(node.value) + "." + node.attr
        if isinstance(node, ast.Call):
            return self.name(node.func)
        if isinstance(node, ast.Subscript):
            return self.name(node.value)
        return ""

    def facts(self, node) -> set[str]:
        if node is None:
            return set()
        if isinstance(node, ast.Name):
            if node.id in self.env:
                return set(self.env[node.id])
            return {"model"} if _MODEL_NAME.search(node.id) else set()
        if isinstance(node, ast.Constant):
            return {"true"} if node.value is True else set()
        if isinstance(node, ast.Await):
            return self.facts(node.value)
        if isinstance(node, ast.keyword):
            return self.facts(node.value)
        if isinstance(node, (ast.List, ast.Set, ast.Tuple)):
            parts = [self.facts(e) for e in node.elts]
            marks = set().union(*parts) - _PROTECTED
            if any(isinstance(e, ast.Constant) and e.value == "*" for e in node.elts):
                marks.add("wildcard")
            if node.elts and all(isinstance(e, ast.Constant) for e in node.elts):
                marks.add("constant_set")
            if "input" in marks and all("input" not in a or "allowed" in a for a in parts):
                marks.add("allowed")
            return marks
        if (
            isinstance(node, ast.Dict)
            and node.keys
            and all(isinstance(e, ast.Constant) for e in node.keys + node.values)
        ):
            return {"constant_set", "fixed_map"}
        if isinstance(node, ast.Subscript) and "fixed_map" in self.facts(node.value):
            return {"allowed"}
        if isinstance(node, ast.Call):
            fn = self.name(node.func)
            args = [*node.args, *node.keywords]
            if isinstance(node.func, ast.Attribute):
                args.append(node.func.value)
            marks = set().union(*(self.facts(e) for e in args)) - _PROTECTED
            if _MODEL_API.search(fn):
                marks.add("model")
            if fn.endswith(".resolve") or fn == "os.path.realpath":
                marks.add("resolved")
            if fn in {"Path", "pathlib.Path"} and len(node.args) == 1 and not node.keywords:
                marks |= self.facts(node.args[0]) & {"allowed", "confined"}
        elif isinstance(node, ast.Attribute):
            marks = self.facts(node.value) - _PROTECTED
            if node.attr in {"output_text", "choices"} or _MODEL_NAME.search(node.attr):
                marks.add("model")
        elif isinstance(node, ast.Lambda):
            return set()
        else:
            marks = set().union(*(self.facts(e) for e in ast.iter_child_nodes(node))) - _PROTECTED
        if self.pro and self.pro.formatted_sql(node):
            marks.add("sql")
        return marks

    def emit(self, node, rule, reason, *, cwe=None, owasp=None):
        scope = ".".join(self.scopes) or "<module>"
        shape = ast.dump(node, include_attributes=False)
        fp = sha(canonical([rule.code, self.path, scope, shape]))
        self.hits.append(
            {
                "rule": rule.code,
                "severity": rule.severity,
                "title": rule.name,
                "cwe": cwe or rule.cwe,
                "owasp": owasp or rule.owasp,
                "detail": reason,
                "guidance": rule.guidance,
                "path": self.path,
                "line": node.lineno,
                "end_line": node.end_lineno or node.lineno,
                "fingerprint": fp,
            }
        )

    def visit_Import(self, node):
        for alias in node.names:
            self.env.pop(alias.asname or alias.name.split(".")[0], None)
            self.aliases[alias.asname or alias.name.split(".")[0]] = (
                alias.name if alias.asname else alias.name.split(".")[0]
            )

    def visit_ImportFrom(self, node):
        for alias in node.names:
            if alias.name != "*" and node.module:
                self.env.pop(alias.asname or alias.name, None)
                self.aliases[alias.asname or alias.name] = node.module + "." + alias.name

    def _assign(self, dest, marks, ref=""):
        if isinstance(dest, ast.Name):
            self.env[dest.id] = marks.copy()
            self.aliases.pop(dest.id, None)
            if ref:
                self.aliases[dest.id] = ref
        elif isinstance(dest, (ast.Tuple, ast.List)):
            for x in dest.elts:
                self._assign(x, marks - _PROTECTED)

    def _store(self, targets, value):
        self.visit(value)
        marks = self.facts(value)
        ref = self.name(value) if isinstance(value, (ast.Name, ast.Attribute)) else ""
        for dest in targets:
            extra = (
                isinstance(dest, ast.Name)
                and _MODEL_NAME.search(dest.id)
                and isinstance(value, (ast.Call, ast.Await, ast.Attribute, ast.Subscript))
            )
            self._assign(dest, marks | ({"model"} if extra else set()), ref)

    def visit_Assign(self, node):
        self._store(node.targets, node.value)

    def visit_AnnAssign(self, node):
        if node.value:
            self._store([node.target], node.value)

    def visit_NamedExpr(self, node):
        self._store([node.target], node.value)

    def visit_AugAssign(self, node):
        self.visit(node.value)
        self._assign(node.target, (self.facts(node.target) | self.facts(node.value)) - _PROTECTED)

    def visit_FunctionDef(self, node):
        prev = (self.env, self.aliases, self.sensitive, self.tool)
        for d in [*node.decorator_list, *node.args.defaults, *node.args.kw_defaults]:
            if d is not None:
                self.visit(d)
        self.env, self.aliases = self.env.copy(), self.aliases.copy()
        roles = [self.name(d).rsplit(".", 1)[-1] for d in node.decorator_list]
        self.sensitive = bool(_SENSITIVE.search(" ".join([node.name, *roles])))
        self.tool = bool(_TOOL.search(node.name)) or any(
            name in {"tool", "call_tool", "function_tool", "register_tool"} for name in roles
        )
        self.scopes.append(node.name)
        args = node.args
        for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]:
            if arg and arg.arg not in {"self", "cls"}:
                self.env[arg.arg] = {"input"} | (
                    {"model"} if _MODEL_NAME.search(arg.arg) else set()
                )
                self.aliases.pop(arg.arg, None)
                if arg.arg in {
                    "eval",
                    "exec",
                    "open",
                    "torch",
                    "pickle",
                    "joblib",
                    "os",
                    "subprocess",
                }:
                    self.aliases[arg.arg] = "<parameter>"
        for s in node.body:
            self.visit(s)
        self.scopes.pop()
        self.env, self.aliases, self.sensitive, self.tool = prev

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        saved = self.env, self.aliases
        self.env, self.aliases = self.env.copy(), self.aliases.copy()
        self.scopes.append(node.name)
        self.generic_visit(node)
        self.scopes.pop()
        self.env, self.aliases = saved

    def _guard(self, expr):
        positive = True
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
            positive, expr = False, expr.operand
        if (
            isinstance(expr, ast.Compare)
            and len(expr.ops) == 1
            and isinstance(expr.left, ast.Name)
            and isinstance(expr.ops[0], (ast.In, ast.NotIn))
            and "constant_set" in self.facts(expr.comparators[0])
        ):
            return expr.left.id, "allowed", positive != isinstance(expr.ops[0], ast.NotIn)
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "is_relative_to"
            and len(expr.args) == 1
            and isinstance(expr.func.value, ast.Name)
            and "resolved" in self.facts(expr.func.value)
            and "input" not in self.facts(expr.args[0])
        ):
            return expr.func.value.id, "confined", positive
        return None

    def visit_If(self, node):
        self.visit(node.test)
        guard = self._guard(node.test)
        start = self.env.copy()
        aliases = self.aliases.copy()
        branches = []
        for truth, body in ((True, node.body), (False, node.orelse)):
            self.env, self.aliases = start.copy(), aliases.copy()
            if guard and truth == guard[2]:
                key, fact, _ = guard
                self.env[key] = self.env.get(key, set()) | {fact}
            for stmt in body:
                self.visit(stmt)
            if not _blocks_exit(body):
                branches.append((self.env, self.aliases))
        if len(branches) == 1:
            self.env, self.aliases = branches[0]
        elif len(branches) == 2:
            (left, la), (right, ra) = branches
            self.env = {}
            for key in set(left) | set(right):
                l, r = left.get(key, set()), right.get(key, set())
                self.env[key] = ((l | r) - _PROTECTED) | (l & r & _PROTECTED)
            self.aliases = {k: v for k, v in la.items() if ra.get(k) == v}
        else:
            self.env, self.aliases = start, aliases

    def visit_Call(self, node):
        name = self.name(node.func)
        core.check(self, node, name, bool(self.pro))
        if self.pro:
            self.pro.check_call(self, node, name)
        self.generic_visit(node)

    def visit_ExceptHandler(self, node):
        if self.pro:
            self.pro.check_handler(self, node)
        self.generic_visit(node)


def inspect_tree(tree: ast.AST, relative_path: str, license: License) -> list[dict]:
    visitor = Visitor(relative_path, license)
    visitor.visit(tree)
    return sorted(
        visitor.hits, key=lambda x: (x["line"], x["end_line"], x["rule"], x["fingerprint"])
    )
