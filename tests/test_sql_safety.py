"""Static SQL safety guard for all non-test Python files in StegChat.

Verifies by AST and text inspection that no raw SQL execution APIs or
dynamically formatted strings flowing into SQLAlchemy query builders exist
outside the exact allowlisted constant SQLite PRAGMA statements in
`extensions.py`.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# SECURITY: the only literal SQL allowed in the entire codebase is this exact
# set of constant SQLite connection PRAGMA statements in `extensions.py`.
ALLOWED_PRAGMA_STATEMENTS = frozenset({
    "PRAGMA secure_delete = ON",
    "PRAGMA foreign_keys = ON",
})

_FORBIDDEN_CALL_NAMES = frozenset({
    "execute",
    "exec_driver_sql",
    "text",
    "literal_column",
    "from_statement",
})

_QUERY_BUILDER_NAMES = frozenset({
    "filter",
    "order_by",
    "group_by",
    "having",
    "select",
})

_TEXT_PATTERNS = (
    ("raw .execute(", re.compile(r"\.execute\s*\(")),
    ("exec_driver_sql", re.compile(r"\bexec_driver_sql\b")),
    ("SQLAlchemy text(", re.compile(r"\btext\s*\(")),
    ("literal_column", re.compile(r"\bliteral_column\b")),
    ("from_statement", re.compile(r"\bfrom_statement\b")),
    ("RAW", re.compile(r"\bRAW\b")),
)


def _iter_non_test_python_files() -> list[Path]:
    """Return every non-test `.py` file under the repository root."""
    files: list[Path] = []
    for path in sorted(ROOT.rglob("*.py")):
        rel = path.relative_to(ROOT)
        parts = rel.parts
        if any(part in {"tests", "venv", ".venv", "__pycache__", ".git"} for part in parts):
            continue
        files.append(path)
    return files


def _call_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _is_allowlisted_pragma_call(rel_path: str, node: ast.Call) -> bool:
    """Return True iff `node` is an exact allowlisted PRAGMA call in extensions.py."""
    if rel_path != "extensions.py":
        return False
    if not isinstance(node.func, ast.Attribute) or node.func.attr != "execute":
        return False
    if node.keywords or len(node.args) != 1:
        return False
    arg = node.args[0]
    return isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value in ALLOWED_PRAGMA_STATEMENTS


def _contains_dynamic_string_construction(node: ast.AST, tainted_vars: set[str]) -> str | None:
    """Detect f-strings, `%`, `+`, `.format(...)`, or tainted vars in an AST subtree."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.JoinedStr):
            return "f-string"
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == "format":
            return ".format()"
        if isinstance(sub, ast.BinOp) and isinstance(sub.op, (ast.Mod, ast.Add)):
            op_name = "%" if isinstance(sub.op, ast.Mod) else "+"
            return f"'{op_name}' string/binary formatting"
        if isinstance(sub, ast.Name) and sub.id in tainted_vars:
            return f"tainted variable '{sub.id}'"
    return None


def _collect_tainted_vars(tree: ast.AST) -> set[str]:
    """Track local variable names assigned via f-strings, `%`, `+`, or `.format()`."""
    tainted: set[str] = set()
    changed = True
    while changed:
        changed = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target_node in node.targets:
                    if isinstance(target_node, ast.Name):
                        target = target_node.id
                        if target not in tainted and _contains_dynamic_string_construction(node.value, tainted):
                            tainted.add(target)
                            changed = True
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                target = node.target.id
                if target not in tainted and _contains_dynamic_string_construction(node.value, tainted):
                    tainted.add(target)
                    changed = True
    return tainted


def test_no_raw_sql_or_dynamic_query_strings_in_application_code():
    """Fail if any non-test Python file uses raw SQL or string-built queries."""
    py_files = _iter_non_test_python_files()
    assert py_files, "Expected non-test Python files to scan"

    violations: list[str] = []
    seen_pragmas: set[str] = set()

    for path in py_files:
        rel_path = path.relative_to(ROOT).as_posix()
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=rel_path)
        tainted_vars = _collect_tainted_vars(tree)

        # AST inspection
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id == "RAW":
                violations.append(f"{rel_path}:{node.lineno}: forbidden identifier 'RAW'")
            elif isinstance(node, ast.Attribute) and node.attr == "RAW":
                violations.append(f"{rel_path}:{node.lineno}: forbidden attribute 'RAW'")
            elif isinstance(node, ast.Call):
                name = _call_name(node.func)
                if name in _FORBIDDEN_CALL_NAMES:
                    if _is_allowlisted_pragma_call(rel_path, node):
                        seen_pragmas.add(node.args[0].value)
                    else:
                        violations.append(f"{rel_path}:{node.lineno}: forbidden SQL call '{name}()'")
                elif name in _QUERY_BUILDER_NAMES:
                    for arg in list(node.args) + [kw.value for kw in node.keywords]:
                        reason = _contains_dynamic_string_construction(arg, tainted_vars)
                        if reason:
                            violations.append(
                                f"{rel_path}:{node.lineno}: dynamic {reason} passed to '{name}()'"
                            )

        # Line-level text inspection (excluding exact allowlisted PRAGMA lines in extensions.py)
        for lineno, line in enumerate(source.splitlines(), start=1):
            stripped = line.strip()
            if rel_path == "extensions.py" and stripped in {
                f'cursor.execute("{stmt}")' for stmt in ALLOWED_PRAGMA_STATEMENTS
            }:
                continue
            for label, pattern in _TEXT_PATTERNS:
                if pattern.search(line):
                    violations.append(f"{rel_path}:{lineno}: forbidden text pattern {label}")

    assert not violations, "SQL safety violations found:\n" + "\n".join(violations)
    assert seen_pragmas == ALLOWED_PRAGMA_STATEMENTS, (
        f"Expected exact PRAGMAs {sorted(ALLOWED_PRAGMA_STATEMENTS)}, found {sorted(seen_pragmas)}"
    )
