"""Reads source code and finds security flaws: Python is parsed into its syntax tree, so the rules look at real
calls and arguments rather than text; every text file is also checked for keys that look real."""
from __future__ import annotations

import ast
import fnmatch
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path

from .rules import RULES

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "env", "__pycache__", "dist", "build", ".mypy_cache", ".pytest_cache", ".tox"}
TEXT_SUFFIXES = {".py", ".js", ".ts", ".tsx", ".jsx", ".cs", ".java", ".go", ".rb", ".php", ".json", ".yml", ".yaml", ".toml",
                 ".ini", ".cfg", ".conf", ".env", ".txt", ".md", ".xml", ".properties", ".sh", ".ps1"}
MAX_BYTES = 2_000_000
IGNORE = re.compile(r"securecode:\s*ignore(?:\s+([A-Z0-9, ]+))?", re.I)

KEY_PATTERNS = [
    ("an AWS access key ID", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("a GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("a Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("a Stripe secret key", re.compile(r"\bsk_live_[A-Za-z0-9]{20,}\b")),
    ("a Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("a private key", re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
]
SECRET_NAME = re.compile(r"(pass(word|wd)?|secret|token|api_?key|private_?key|credential|auth_?key)$", re.I)
PLACEHOLDER = re.compile(r"^(|x+|\*+|changeme|change-me|your[_-].*|<.*>|\$\{.*\}|example.*|dummy|test|password|secret|todo|none|null)$", re.I)
SQL_START = re.compile(r"^\s*(select|insert|update|delete|replace|create|drop|alter|with)\b", re.I)


@dataclass
class Finding:
    rule: str
    name: str
    severity: str
    cwe: int
    file: str
    line: int
    column: int
    code: str
    why: str
    fix: str
    detail: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


def _dotted(node: ast.AST) -> str:
    """The called name as written: subprocess.run, hashlib.md5, cursor.execute."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _dotted(node.func)
    return ""


def _kw(call: ast.Call, name: str):
    return next((k.value for k in call.keywords if k.arg == name), None)


def _is_const(node, value=None) -> bool:
    return isinstance(node, ast.Constant) and (value is None or node.value == value)


def _built_string(node) -> bool:
    """A string put together at run time: an f-string with values, %, + or .format()."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
        if _literal(node.left) and _literal(node.right):
            return False  # "SELECT a " + "FROM b": only fixed text, nothing comes in at run time
        return _stringy(node.left) or _stringy(node.right)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return _stringy(node.func.value)
    return False


def _literal(node) -> bool:
    """Text fixed in the source: a string constant, an f-string with no values, or such pieces joined with +
    (also a tuple of them, for "%s %s" % ("a", "b"))."""
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, int, float)):
        return True
    if isinstance(node, ast.JoinedStr):
        return not any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _literal(node.left) and _literal(node.right)
    if isinstance(node, ast.Tuple):
        return all(_literal(e) for e in node.elts)
    return False


def _stringy(node) -> bool:
    return (isinstance(node, ast.Constant) and isinstance(node.value, str)) or isinstance(node, ast.JoinedStr) or _built_string(node) \
        or (isinstance(node, ast.BinOp) and _literal(node) and _stringy(node.left))


def _first_text(node) -> str:
    """The literal start of a built string, to tell SQL from other text."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value for v in node.values if isinstance(v, ast.Constant))
    if isinstance(node, ast.BinOp):
        return _first_text(node.left)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        return _first_text(node.func.value)
    return ""


class _PythonRules(ast.NodeVisitor):
    def __init__(self):
        self.hits: list[tuple[str, ast.AST, str]] = []
        self.sql_vars: dict[str, bool] = {}  # names assigned a built SQL string

    def hit(self, rule: str, node: ast.AST, detail: str = "") -> None:
        self.hits.append((rule, node, detail))

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            name = target.id if isinstance(target, ast.Name) else target.attr if isinstance(target, ast.Attribute) else None
            if name:
                self._check_secret(name, node.value, node)
                if name.upper() == "DEBUG" and _is_const(node.value, True):
                    self.hit("SC009", node, "DEBUG = True")
                if _built_string(node.value) and SQL_START.match(_first_text(node.value)):
                    self.sql_vars[name] = True
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if isinstance(node.target, ast.Name) and node.value is not None:
            self._check_secret(node.target.id, node.value, node)
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict) -> None:
        for k, v in zip(node.keys, node.values):
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                self._check_secret(k.value, v, v)
        self.generic_visit(node)

    def _check_secret(self, name: str, value, node) -> None:
        if SECRET_NAME.search(name.replace("-", "_")) and isinstance(value, ast.Constant) and isinstance(value.value, str):
            text = value.value.strip()
            if len(text) >= 8 and not PLACEHOLDER.match(text) and " " not in text:
                self.hit("SC001", node, f"{name} is set to a literal value")

    def visit_Call(self, node: ast.Call) -> None:
        name = _dotted(node.func)
        last = name.rsplit(".", 1)[-1]
        args = node.args
        if name in ("hashlib.md5", "hashlib.sha1", "md5", "sha1") or (name == "hashlib.new" and args and _is_const(args[0]) and str(args[0].value).lower() in ("md5", "sha1")):
            if not _is_const(_kw(node, "usedforsecurity"), False):
                self.hit("SC003", node, name)
        if name in ("pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads", "marshal.load", "marshal.loads", "shelve.open"):
            self.hit("SC004", node, name)
        if name in ("yaml.load", "yaml.load_all"):
            loader = _kw(node, "Loader") or (args[1] if len(args) > 1 else None)
            if not (loader is not None and "Safe" in _dotted(loader)):
                self.hit("SC004", node, f"{name} without SafeLoader")
        if last in ("execute", "executemany", "executescript", "raw", "read_sql", "read_sql_query") and args:
            q = args[0]
            if (_built_string(q) and SQL_START.match(_first_text(q))) or (isinstance(q, ast.Name) and self.sql_vars.get(q.id)):
                self.hit("SC005", node, f"{name}() with a query built from strings")
        if name.startswith("subprocess.") and _is_const(_kw(node, "shell"), True):
            self.hit("SC006", node, f"{name}(shell=True)")
        if name in ("os.system", "os.popen", "commands.getoutput"):
            if not (args and _is_const(args[0])):
                self.hit("SC006", node, name)
        if name in ("eval", "exec") and args and not _is_const(args[0]):
            self.hit("SC007", node, f"{name}() on a value that isn't a literal")
        if _is_const(_kw(node, "verify"), False):
            self.hit("SC008", node, f"{name}(verify=False)")
        if name in ("ssl._create_unverified_context",):
            self.hit("SC008", node, name)
        if last == "run" and _is_const(_kw(node, "debug"), True):
            self.hit("SC009", node, f"{name}(debug=True)")
        host = _kw(node, "host") or (args[0] if last in ("run", "serve", "make_server", "bind") and args else None)
        if _is_const(host, "0.0.0.0"):
            self.hit("SC010", node, "0.0.0.0")
        if name in ("tempfile.mktemp", "mktemp"):
            self.hit("SC011", node, name)
        self.generic_visit(node)

    def visit_FunctionDef(self, node) -> None:
        # random.* inside something named for a secret (make_token, generate_password, reset_code…)
        if re.search(r"(token|password|secret|otp|code|salt|nonce|key)", node.name, re.I):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and _dotted(sub.func).startswith("random."):
                    self.hit("SC012", sub, f"{_dotted(sub.func)} in {node.name}()")
        self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef


def _ignored(line: str, rule: str) -> bool:
    m = IGNORE.search(line)
    return bool(m) and (not m.group(1) or rule in {x.strip().upper() for x in m.group(1).split(",")})


def scan_text(text: str, path: str) -> list[Finding]:
    """Every rule that applies to one file's text."""
    lines = text.splitlines()
    out: list[Finding] = []

    def add(rule_id: str, line: int, col: int, detail: str) -> None:
        source = lines[line - 1] if 0 < line <= len(lines) else ""
        if _ignored(source, rule_id) or (line > 1 and _ignored(lines[line - 2], rule_id) and lines[line - 2].strip().startswith("#")):
            return
        r = RULES[rule_id]
        out.append(Finding(r.id, r.name, r.severity, r.cwe, path, line, col + 1, source.strip()[:200], r.why, r.fix, detail))

    for i, line in enumerate(lines, 1):
        for label, pattern in KEY_PATTERNS:
            m = pattern.search(line)
            if m:
                add("SC002", i, m.start(), f"looks like {label}")
    if path.endswith(".py"):
        try:
            tree = ast.parse(text, filename=path)
        except SyntaxError:
            return out
        v = _PythonRules()
        v.visit(tree)
        seen = set()
        for rule_id, node, detail in v.hits:
            key = (rule_id, getattr(node, "lineno", 0))
            if key not in seen:
                seen.add(key)
                add(rule_id, getattr(node, "lineno", 0), getattr(node, "col_offset", 0), detail)
    return sorted(out, key=lambda f: (f.line, f.rule))


def scan_path(root: str | os.PathLike, exclude: list[str] | None = None) -> list[Finding]:
    """Every finding under a folder (or in one file), with paths relative to it and / between folders.
    exclude: glob patterns of paths to leave out, such as "examples/*" or "tests/*"."""
    root = Path(root)
    files = [root] if root.is_file() else [p for p in root.rglob("*") if p.is_file() and not any(part in SKIP_DIRS for part in p.relative_to(root).parts)]
    if exclude and not root.is_file():
        files = [p for p in files if not any(fnmatch.fnmatch(p.relative_to(root).as_posix(), g) for g in exclude)]
    out: list[Finding] = []
    for p in sorted(files):
        if (p.suffix.lower() not in TEXT_SUFFIXES and p.name != ".env") or p.stat().st_size > MAX_BYTES:
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = p.name if root.is_file() else p.relative_to(root).as_posix()
        out.extend(scan_text(text, rel))
    return out
