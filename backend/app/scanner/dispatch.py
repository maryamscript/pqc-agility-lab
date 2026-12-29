"""The one entry point every caller uses to scan source text."""

import ast

from app.scanner.cpp_analyzer import scan_cpp_source
from app.scanner.cpp_ast import scan_cpp_ast
from app.scanner.patterns import scan_cpp_extended
from app.scanner.python_ast import CryptoFinding, CryptoScanner, worth_checking


# "ast" is the scanner.  "extended" and "basic" are the earlier regex versions,
# kept unchanged so the improvement can be measured against them.
CPP_ENGINES = {
    "ast": scan_cpp_ast,
    "extended": scan_cpp_extended,
    "basic": scan_cpp_source,
}


class SourceTooComplex(ValueError):
    """The source nests too deeply to be analysed safely."""


def scan_text(
    source: str,
    filename: str = "submitted.py",
    language: str = "python",
    cpp_engine: str = "ast",
    own_packages: frozenset[str] = frozenset(),
) -> list[CryptoFinding]:
    """
    Scan source text.

    language      "python" or "cpp"
    cpp_engine    "ast" (default), or "extended" / "basic" for the old regexes
    own_packages  Python packages that are part of the scanned project itself

    Raises SyntaxError for invalid Python, SourceTooComplex for
    pathologically nested code and ValueError for unsupported input.
    """

    if language == "python":
        try:
            # Always parsed, so that broken Python is reported and not passed over.
            tree = ast.parse(source, filename=filename)
            if not worth_checking(source):
                return []
            scanner = CryptoScanner(filename, own_packages)
            scanner.visit(tree)
        except (RecursionError, MemoryError):
            raise SourceTooComplex(
                "Source is nested too deeply to analyse"
            ) from None
        return scanner.findings

    if language == "cpp":
        if cpp_engine not in CPP_ENGINES:
            raise ValueError(f"Unknown cpp_engine: {cpp_engine}")
        return CPP_ENGINES[cpp_engine](source, filename)

    raise ValueError(f"Unsupported language: {language}")
