"""Scan a file or a whole folder from disk."""

import io
import os
import tokenize
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from functools import partial
from pathlib import Path
from typing import NamedTuple

from app.scanner.dispatch import scan_text
from app.scanner.python_ast import CryptoFinding, worth_checking


PYTHON_EXTENSIONS = {".py"}

CPP_EXTENSIONS = {
    ".cpp", ".cc", ".cxx", ".h", ".hpp", ".hh", ".hxx", ".c",
}

# Other people's code and generated output.  Hidden folders (.git, .venv, ...)
# and Python virtual environments of any name are left out as well.
EXCLUDED_FOLDERS = {
    "node_modules", "site-packages", "__pycache__", "venv",
    "build", "dist", "cmakefiles",
    "vendor", "vendored", "third_party", "third-party", "thirdparty", "3rdparty",
}

MAX_FILE_BYTES = 10_000_000

# Starting helper processes takes about half a second, so they are used only
# for a folder that is large enough to win that back.
BYTES_WORTH_SHARING = 4_000_000
MAX_WORKERS = 8


class Skipped(NamedTuple):
    file: str
    reason: str


class ScanResult(NamedTuple):
    findings: list[CryptoFinding]
    skipped: list[Skipped]
    files: int          # files that were checked, without the skipped ones
    lines: int          # their lines, comments and blank lines included
    left_out: list[str]     # folders that were not entered


def detect_language(filename: str) -> str:
    """Return "python" or "cpp", from the file extension."""

    extension = Path(filename).suffix.lower()

    if extension in PYTHON_EXTENSIONS:
        return "python"

    if extension in CPP_EXTENSIONS:
        return "cpp"

    raise ValueError(f"Unsupported file extension: {extension}")


class _File(NamedTuple):
    name: str           # relative to the scanned folder, with "/"
    size: int


def _never_entered(entry: os.DirEntry) -> bool:
    """Links are left out too, so that a link cannot lead outside the folder."""
    name = entry.name.lower()
    return (name.startswith(".") or name in EXCLUDED_FOLDERS or name.startswith("cmake-build")
            or entry.is_symlink() or entry.is_junction())


def _walk(folder: Path, left_out: list[str]) -> list[_File]:
    """
    Every Python and C/C++ file in a folder, in a fixed order.  The system
    gives type and size together with the names, so no file is asked twice.
    """
    found, waiting = [], [""]
    while waiting:
        inside = waiting.pop()
        try:
            with os.scandir(os.path.join(folder, inside)) as listing:
                entries = sorted(listing, key=lambda entry: entry.name)
        except OSError:                             # not allowed to look inside
            left_out.append(inside[:-1] or ".")
            continue
        if inside and any(entry.name == "pyvenv.cfg" for entry in entries):
            left_out.append(inside[:-1])            # a Python virtual environment
            continue
        folders = []
        for entry in entries:
            if entry.is_dir():
                (left_out if _never_entered(entry) else folders).append(inside + entry.name)
            elif (os.path.splitext(entry.name)[1].lower() in PYTHON_EXTENSIONS | CPP_EXTENSIONS
                    and not entry.is_symlink()):
                try:
                    found.append(_File(inside + entry.name, entry.stat(follow_symlinks=False).st_size))
                except OSError:
                    found.append(_File(inside + entry.name, 0))
        waiting += [name + "/" for name in reversed(folders)]
    left_out.sort()
    return found


def source_files(folder: Path) -> list[Path]:
    """Every Python and C/C++ file in a folder, in a fixed order."""
    return [Path(folder, file.name) for file in _walk(Path(folder), [])]


def _own_packages(files: list[_File]) -> frozenset[str]:
    """
    Python packages that the scanned folder itself contains, at its top or in
    src/ or lib/.  `import rsa` inside the rsa project is not a library call.
    """
    found = set()
    for file in files:
        parts = file.name.split("/")
        if parts[0] in ("src", "lib", "python") and len(parts) > 1:
            del parts[0]
        if len(parts) == 2 and parts[1] == "__init__.py":
            found.add(parts[0])
        elif len(parts) == 1 and parts[0].endswith(".py"):
            found.add(parts[0][:-3])
    return frozenset(found)


def _read(path: str, language: str) -> str:
    """
    The text of a source file.  Older projects hold a few files in another
    encoding, often only for a name in a comment.  A C compiler accepts any
    bytes there, so each one is read as a letter; Python says which it is.
    """
    with open(path, "rb") as file:
        data = file.read()
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        if b"\0" in data:
            raise                       # UTF-16, or not text at all
        encoding = "latin-1"
        if language == "python":
            encoding = tokenize.detect_encoding(io.BytesIO(data).readline)[0]
        try:
            text = data.decode(encoding)
        except LookupError:             # such as "zlib_codec", which is not for text
            raise ValueError(f"unknown encoding {encoding}") from None
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _scan_one(
    path: str, name: str, own: frozenset[str] = frozenset(), folder: bool = False,
) -> tuple[list[CryptoFinding], int]:
    language = detect_language(path)
    text = _read(path, language)
    lines = text.count("\n") + (text[-1:] not in ("", "\n"))
    if folder and language == "python" and not worth_checking(text):
        return [], lines        # nothing to find, so there is no need to parse it
    return scan_text(text, name, language, own_packages=own), lines


def _scan_file(
    root: str, own: frozenset[str], file: _File,
) -> tuple[list[CryptoFinding], int, Skipped | None]:
    """Scan one file of a folder; a file that cannot be scanned is not an error."""
    name = file.name
    try:
        if file.size > MAX_FILE_BYTES:
            return [], 0, Skipped(name, "larger than 10 MB")
        return *_scan_one(os.path.join(root, name), name, own, folder=True), None
    except UnicodeDecodeError:
        return [], 0, Skipped(name, "not UTF-8 text")
    except SyntaxError as error:
        reason = f"invalid Python at line {error.lineno}" if error.lineno else str(error)
        return [], 0, Skipped(name, reason)
    except (OSError, ValueError) as error:
        return [], 0, Skipped(name, str(error))


def _scan_files(root: str, own: frozenset[str], files: list[_File]) -> list[tuple]:
    return [_scan_file(root, own, file) for file in files]


def _workers_for(files: list[_File]) -> int:
    if sum(file.size for file in files) < BYTES_WORTH_SHARING:
        return 1
    return min(MAX_WORKERS, os.cpu_count() or 1)


def _scan_shared(root: str, own: frozenset[str], files: list[_File], workers: int) -> list[tuple]:
    """The same as _scan_files, with the work shared between processes."""
    # Parts of about equal size, several for each process.
    share = sum(file.size for file in files) / (workers * 6)
    parts, size = [[]], 0
    for file in files:
        if parts[-1] and size + file.size > share:
            parts.append([])
            size = 0
        parts[-1].append(file)
        size += file.size
    try:
        with ProcessPoolExecutor(min(workers, len(parts))) as pool:
            # map() returns the parts in order, so the result does not depend
            # on which process finishes first.
            return [result for part in pool.map(partial(_scan_files, root, own), parts)
                    for result in part]
    except (BrokenProcessPool, OSError):
        return _scan_files(root, own, files)     # no helpers available: do it here


def scan_path(
    path: str | Path, workers: int | None = 1,
) -> tuple[list[CryptoFinding], list[Skipped]]:
    """The findings and the skipped files of `scan`."""
    return scan(path, workers)[:2]


def scan(path: str | Path, workers: int | None = 1) -> ScanResult:
    """
    Scan one file, or every source file in a folder.

    For a folder, file names in the findings are relative to it, and a file
    that cannot be read or parsed is returned in `skipped` instead of stopping
    the scan.  For a single file such an error is raised.

    `workers` is the number of processes that share a folder; None picks it
    from the size of the folder.  The result is the same for any number.
    """

    root = Path(path)

    if not root.exists():
        raise FileNotFoundError(f"No such file or folder: {path}")

    if not root.is_dir():
        findings, lines = _scan_one(str(root), str(path))
        return ScanResult(findings, [], 1, lines, [])

    left_out: list[str] = []
    files = _walk(root, left_out)
    if workers is None:
        workers = _workers_for(files)
    own = _own_packages(files)
    results = (_scan_shared(str(root), own, files, workers) if workers > 1 and len(files) > 1
               else _scan_files(str(root), own, files))

    findings = [finding for found, _, _ in results for finding in found]
    skipped = [skip for _, _, skip in results if skip]
    return ScanResult(findings, skipped, len(files) - len(skipped),
                      sum(lines for _, lines, _ in results), left_out)
