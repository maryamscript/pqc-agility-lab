"""Shared helper used by the /cbom and /simulation routes and the benchmark."""

import ast

from app.scanner.cpp_analyzer import scan_cpp_source
from app.scanner.patterns import scan_cpp_extended
from app.scanner.python_ast import CryptoFinding, CryptoScanner


class SourceTooComplex(ValueError):
    """The source nests too deeply to be analysed safely."""


def scan_text(
    source: str,
    filename: str = "submitted.py",
    language: str = "python",
    cpp_engine: str = "extended",
) -> list[CryptoFinding]:
    """
    Scan source text.

    language    "python" or "cpp"
    cpp_engine  "extended" (patterns.py, default) or "basic" (the
                original two-rule cpp_analyzer)

    Raises SyntaxError for invalid Python, SourceTooComplex for
    pathologically nested code and ValueError for unsupported input.
    """

    if language == "python":
        try:
            tree = ast.parse(source, filename=filename)
            scanner = CryptoScanner(filename)
            scanner.visit(tree)
        except RecursionError:
            raise SourceTooComplex(
                "Source is nested too deeply to analyse"
            ) from None
        return scanner.findings

    if language == "cpp":
        if cpp_engine == "extended":
            return scan_cpp_extended(source, filename)
        if cpp_engine == "basic":
            return scan_cpp_source(source, filename)
        raise ValueError(f"Unknown cpp_engine: {cpp_engine}")

    raise ValueError(f"Unsupported language: {language}")
