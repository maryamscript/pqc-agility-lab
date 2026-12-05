
import re
import json
import sys

from dataclasses import asdict
from pathlib import Path

from app.scanner.python_ast import CryptoFinding


# --------------------------------------------------------------
# C++ cryptographic patterns
# --------------------------------------------------------------

# First call argument (e.g. "rsa", "&rsa", "ctx->key").  It must START
# with a non-space character and is capped at 200 characters.  An
# unbounded "[^,]+" after "\s*" lets crafted input (a long run of
# spaces) force quadratic regex backtracking; see threat T4.
FIRST_ARG = r"[^,\s][^,]{0,199}"

RSA_PATTERN = re.compile(
    r"\bRSA_generate_key_ex\s*\(\s*" + FIRST_ARG + r",\s*(\d+)"
)

ECC_PATTERN = re.compile(
    r"\bEC_KEY_new_by_curve_name\s*\(\s*(\w+)\s*\)"
)


# --------------------------------------------------------------
# Remove comments and string literals
# --------------------------------------------------------------

IGNORED_PATTERN = re.compile(
    r'//[^\n]*|/\*[\s\S]*?\*/|'
    r'"(?:\\.|[^"\\])*"|'
    r"'(?:\\.|[^'\\])*'"
)


def mask_ignored_text(source_code: str) -> str:

    return IGNORED_PATTERN.sub(
        lambda match: re.sub(
            r"[^\n]",
            " ",
            match.group(0)
        ),
        source_code
    )


# --------------------------------------------------------------
# C++ source analyzer
# --------------------------------------------------------------

def scan_cpp_source(
    source_code: str,
    filename: str = "submitted.cpp"
) -> list[CryptoFinding]:

    findings = []

    source = mask_ignored_text(source_code)

    # Detect RSA key generation
    for match in RSA_PATTERN.finditer(source):

        line = source.count("\n", 0, match.start()) + 1

        column = match.start() - (
            source.rfind("\n", 0, match.start()) + 1
        )

        findings.append(
            CryptoFinding(
                file=filename,
                line=line,
                column=column,
                primitive="RSA",
                library="OpenSSL",
                key_size=int(match.group(1)),
                curve=None,
                quantum_vulnerable=True,
                evidence="RSA_generate_key_ex(...)"
            )
        )

    # Detect ECC key configuration
    for match in ECC_PATTERN.finditer(source):

        line = source.count("\n", 0, match.start()) + 1

        column = match.start() - (
            source.rfind("\n", 0, match.start()) + 1
        )

        findings.append(
            CryptoFinding(
                file=filename,
                line=line,
                column=column,
                primitive="ECC",
                library="OpenSSL",
                key_size=None,
                curve=match.group(1),
                quantum_vulnerable=True,
                evidence="EC_KEY_new_by_curve_name(...)"
            )
        )

    findings.sort(
        key=lambda finding: (
            finding.line,
            finding.column
        )
    )

    return findings


# --------------------------------------------------------------
# File scanning
# --------------------------------------------------------------

def scan_cpp_file(filename: str) -> list[CryptoFinding]:

    source_code = Path(filename).read_text(
        encoding="utf-8"
    )

    return scan_cpp_source(
        source_code,
        filename
    )


# --------------------------------------------------------------
# Command-line interface
# --------------------------------------------------------------

def main():

    if len(sys.argv) != 2:

        print(
            "Usage: python -m app.scanner.cpp_analyzer "
            "<cpp_file>"
        )

        sys.exit(1)

    filename = sys.argv[1]

    try:

        findings = scan_cpp_file(filename)

    except OSError as error:

        print(f"Error reading file: {error}")

        sys.exit(1)

    print(
        json.dumps(
            [asdict(finding) for finding in findings],
            indent=2
        )
    )


if __name__ == "__main__":
    main()
