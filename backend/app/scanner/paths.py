"""Scan a file or a whole folder from disk."""

import os
from pathlib import Path
from typing import NamedTuple

from app.scanner.dispatch import scan_text
from app.scanner.python_ast import CryptoFinding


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


class Skipped(NamedTuple):
    file: str
    reason: str


def detect_language(filename: str) -> str:
    """Return "python" or "cpp", from the file extension."""

    extension = Path(filename).suffix.lower()

    if extension in PYTHON_EXTENSIONS:
        return "python"

    if extension in CPP_EXTENSIONS:
        return "cpp"

    raise ValueError(f"Unsupported file extension: {extension}")


def source_files(folder: Path) -> list[Path]:
    """Every Python and C/C++ file in a folder, in a fixed order."""

    found = []

    # os.walk does not follow links, so a link cannot lead outside the folder.
    for current, folders, files in os.walk(folder):
        folders[:] = sorted(
            name for name in folders
            if not name.startswith(".")
            and name.lower() not in EXCLUDED_FOLDERS
            and not name.lower().startswith("cmake-build")
            and not os.path.exists(os.path.join(current, name, "pyvenv.cfg"))
        )
        for name in sorted(files):
            path = Path(current, name)
            if (path.suffix.lower() in PYTHON_EXTENSIONS | CPP_EXTENSIONS
                    and not path.is_symlink()):
                found.append(path)

    return found


def _scan_one(path: Path, name: str) -> list[CryptoFinding]:
    language = detect_language(path.name)
    return scan_text(path.read_text(encoding="utf-8-sig"), name, language)


def scan_path(path: str | Path) -> tuple[list[CryptoFinding], list[Skipped]]:
    """
    Scan one file, or every source file in a folder.

    For a folder, file names in the findings are relative to it, and a file
    that cannot be read or parsed is returned in `skipped` instead of stopping
    the scan.  For a single file such an error is raised.
    """

    root = Path(path)

    if not root.exists():
        raise FileNotFoundError(f"No such file or folder: {path}")

    if not root.is_dir():
        return _scan_one(root, str(path)), []

    findings: list[CryptoFinding] = []
    skipped: list[Skipped] = []

    for file in source_files(root):
        name = file.relative_to(root).as_posix()
        try:
            if file.stat().st_size > MAX_FILE_BYTES:
                skipped.append(Skipped(name, "larger than 10 MB"))
                continue
            findings.extend(_scan_one(file, name))
        except UnicodeDecodeError:
            skipped.append(Skipped(name, "not UTF-8 text"))
        except SyntaxError as error:
            skipped.append(Skipped(name, f"invalid Python at line {error.lineno}"))
        except (OSError, ValueError) as error:
            skipped.append(Skipped(name, str(error)))

    return findings, skipped
