"""
Extended C/C++ detection rules for OpenSSL-style code.

The team's analyzer (``cpp_analyzer.py``) recognises two calls:
``RSA_generate_key_ex`` and ``EC_KEY_new_by_curve_name``.  This module adds
the other common ways OpenSSL creates RSA / elliptic-curve keys, and reuses
the analyzer's ``mask_ignored_text`` so comments and string literals are
still ignored.

Use ``scan_cpp_extended(source, filename)``: it is a superset of
``scan_cpp_source`` and returns the same ``CryptoFinding`` objects.

Rules are narrow on purpose: one rule per key-generation step, so one key is
reported once.  "Enrichment" patterns fill in an RSA key size or EC curve that
appears a few lines after the main call (the usual EVP_PKEY_CTX style).
"""

import re
from bisect import bisect_right
from dataclasses import dataclass
from typing import Optional

from app.scanner.cpp_analyzer import mask_ignored_text
from app.scanner.python_ast import CryptoFinding


# First call argument (e.g. "rsa", "&rsa", "ctx->key").  It must START with a
# non-space character and is capped at 200 characters.  An unbounded
# "[^,]+" after "\\s*" lets crafted input (a long run of spaces) force
# quadratic regex backtracking: ~3 s for 90,000 spaces when we measured it.
FIRST_ARG = r"[^,\s][^,]{0,199}"


@dataclass(frozen=True)
class CppRule:
    name: str                              # shown as evidence
    primitive: str                         # "RSA" or "ECC"
    pattern: re.Pattern
    key_size_group: Optional[int] = None   # regex group holding the key size
    curve_group: Optional[int] = None      # regex group holding a NID_* curve
    curve_from_string: bool = False        # curve is a "string literal" arg
    fixed_curve: Optional[str] = None      # curve implied by the rule itself


RULES: list[CppRule] = [
    # ---------------------------------------------------------------- RSA
    CppRule("RSA_generate_key_ex", "RSA",
            re.compile(r"\bRSA_generate_key_ex\s*\(\s*" + FIRST_ARG + r",\s*(\d+)"),
            key_size_group=1),
    CppRule("RSA_generate_key", "RSA",
            re.compile(r"\bRSA_generate_key\s*\(\s*(\d+)"),
            key_size_group=1),
    CppRule("EVP_RSA_gen", "RSA",
            re.compile(r"\bEVP_RSA_gen\s*\(\s*(\d+)"),
            key_size_group=1),
    CppRule("EVP_PKEY_CTX_new_id(EVP_PKEY_RSA)", "RSA",
            re.compile(r"\bEVP_PKEY_CTX_new_id\s*\(\s*EVP_PKEY_RSA\b")),
    # ---------------------------------------------------------------- ECC
    CppRule("EC_KEY_new_by_curve_name", "ECC",
            re.compile(r"\bEC_KEY_new_by_curve_name\s*\(\s*(\w+)"),
            curve_group=1),
    CppRule("EVP_EC_gen", "ECC",
            re.compile(r"\bEVP_EC_gen\s*\("),
            curve_from_string=True),
    CppRule("EVP_PKEY_CTX_new_id(EVP_PKEY_EC)", "ECC",
            re.compile(r"\bEVP_PKEY_CTX_new_id\s*\(\s*EVP_PKEY_EC\b")),
    CppRule("EVP_PKEY_CTX_new_id(EVP_PKEY_X25519)", "ECC",
            re.compile(r"\bEVP_PKEY_CTX_new_id\s*\(\s*EVP_PKEY_X25519\b"),
            fixed_curve="X25519"),
    CppRule("EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519)", "ECC",
            re.compile(r"\bEVP_PKEY_CTX_new_id\s*\(\s*EVP_PKEY_ED25519\b"),
            fixed_curve="Ed25519"),
]

# Enrichment patterns, searched in the lines that follow a main match.
RSA_KEYGEN_BITS = re.compile(
    r"\bEVP_PKEY_CTX_set_rsa_keygen_bits\s*\(\s*" + FIRST_ARG + r",\s*(\d+)"
)
EC_PARAMGEN_CURVE = re.compile(
    r"\bEVP_PKEY_CTX_set_ec_paramgen_curve_nid\s*\(\s*" + FIRST_ARG + r",\s*(\w+)"
)
STRING_ARGUMENT = re.compile(r'\s*"([^"]+)"')

LOOKAHEAD_LINES = 8


def _line_starts(text: str) -> list[int]:
    """Offset of the first character of every line (built once per scan)."""
    starts = [0]
    starts.extend(m.end() for m in re.finditer(r"\n", text))
    return starts


def _line_and_column(starts: list[int], offset: int) -> tuple[int, int]:
    index = bisect_right(starts, offset) - 1
    return index + 1, offset - starts[index]


def _following_text(
    text: str, starts: list[int], offset: int
) -> str:
    """The rest of the current line plus the next LOOKAHEAD_LINES lines."""
    index = bisect_right(starts, offset) - 1
    last = index + LOOKAHEAD_LINES + 1
    end = starts[last] if last < len(starts) else len(text)
    return text[offset:end]


def scan_cpp_extended(
    source_code: str,
    filename: str = "submitted.cpp",
) -> list[CryptoFinding]:
    """Scan C/C++ text with the extended rule set."""

    masked = mask_ignored_text(source_code)   # same length as the original
    starts = _line_starts(masked)
    findings: list[CryptoFinding] = []

    for rule in RULES:
        for match in rule.pattern.finditer(masked):
            key_size = None
            curve = rule.fixed_curve
            window = _following_text(masked, starts, match.start())

            if rule.key_size_group:
                key_size = int(match.group(rule.key_size_group))

            if rule.curve_group:
                curve = match.group(rule.curve_group)

            if rule.curve_from_string:
                # The string's text is blanked in `masked`, but positions are
                # preserved, so read the curve name from the original source.
                found = STRING_ARGUMENT.match(source_code, match.end())
                if found:
                    curve = found.group(1)

            if rule.primitive == "RSA" and key_size is None:
                found = RSA_KEYGEN_BITS.search(window)
                if found:
                    key_size = int(found.group(1))

            if rule.primitive == "ECC" and curve is None:
                found = EC_PARAMGEN_CURVE.search(window)
                if found:
                    curve = found.group(1)

            line, column = _line_and_column(starts, match.start())

            findings.append(
                CryptoFinding(
                    file=filename,
                    line=line,
                    column=column,
                    primitive=rule.primitive,
                    library="OpenSSL",
                    key_size=key_size,
                    curve=curve,
                    quantum_vulnerable=True,
                    evidence=rule.name if rule.name.endswith(")") else f"{rule.name}(...)",
                )
            )

    findings.sort(key=lambda f: (f.line, f.column))
    return findings
