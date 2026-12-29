"""Shared helpers: which files are scanned, and what counts as one statement."""
import ast
import json
import os
import re
from bisect import bisect_right
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPOS_DIR = HERE / "repos"
PY_EXT = {".py"}
C_EXT = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".tox", "venv", ".venv"}


def load_repos(name="repos.json"):
    return json.loads((HERE / name).read_text(encoding="utf-8"))["repos"]


def source_files(root):
    """Yield (relative posix path, language) in a fixed order."""
    found = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            ext = os.path.splitext(name)[1].lower()
            language = "python" if ext in PY_EXT else "cpp" if ext in C_EXT else None
            if language:
                path = Path(folder, name).relative_to(root).as_posix()
                found.append((path, language))
    return sorted(found)


def read_source(path):
    """Text with normalised newlines, or None if it is not UTF-8."""
    try:
        return Path(path).read_bytes().decode("utf-8").replace("\r\n", "\n")
    except (UnicodeDecodeError, OSError):
        return None


C_IGNORED = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'')
C_DIRECTIVE = re.compile(r"^[ \t]*#(?:[^\n]*\\\n)*[^\n]*", re.M)


def _blank(match, fill=" "):
    return re.sub(r"[^\n]", fill, match.group(0))


def _c_spans(text):
    # Comments become spaces; string contents become "x" so that a statement
    # still includes its strings but their punctuation is not seen.
    masked = C_IGNORED.sub(
        lambda m: _blank(m, " " if m.group(0)[0] == "/" else "x"), text)
    masked = C_DIRECTIVE.sub(_blank, masked)
    starts = [0] + [m.end() for m in re.finditer("\n", text)]
    line_of = lambda offset: bisect_right(starts, offset)  # noqa: E731
    spans, begin, depth = [], 0, 0
    for index, char in enumerate(masked):
        if char == "(":
            depth += 1
        elif char == ")":
            depth = max(0, depth - 1)
        elif char in "{}" or (char == ";" and depth == 0):
            body = masked[begin:index]
            if body.strip():
                first = begin + len(body) - len(body.lstrip())
                spans.append((line_of(first), line_of(index)))
            begin, depth = index + 1, 0
    return spans


def _python_spans(text):
    spans = []
    for node in ast.walk(ast.parse(text)):
        if not isinstance(node, ast.stmt):
            continue
        body = getattr(node, "body", None)
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            continue  # docstring: every line stands alone
        if body and isinstance(body, list):
            last = max(node.lineno, body[0].lineno - 1)  # header only
        else:
            last = node.end_lineno
        spans.append((node.lineno, last))
    return spans


def statement_spans(text, language):
    """Return line -> (first line, last line) of the statement holding it.

    A line outside any statement (comment, docstring, directive) is its own
    span. If several statements share a line, the shortest one wins.
    """
    try:
        spans = _python_spans(text) if language == "python" else _c_spans(text)
    except (SyntaxError, RecursionError, ValueError):
        spans = []
    table = {}
    for first, last in sorted(spans, key=lambda s: (s[1] - s[0], s)):
        for line in range(first, last + 1):
            table.setdefault(line, (first, last))
    return lambda line: table.get(line, (line, line))
