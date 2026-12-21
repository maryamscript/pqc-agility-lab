"""
Benchmarks for PQC-Agility-Lab.

Three measurements:

1. accuracy   - precision/recall of the scanners on a labelled corpus
                 (Python, C/C++ "ast", and the two earlier regex versions
                 "extended" and "basic", so the improvement is visible)
2. throughput - scan time against input size (median of several runs)
3. crypto     - key-generation time for classical algorithms (needs the
                'cryptography' package) and ML-KEM-768 (needs 'oqs');
                anything unavailable is reported as skipped, never faked.

Run from the backend/ folder:

    python -m app.benchmark.runner --output ../generated/benchmark.json
"""

import argparse
import json
import platform
import statistics
import time
from pathlib import Path
from typing import Any

from app.scanner.dispatch import scan_text

# ----------------------------------------------------------------------
# 1. Accuracy corpus
#
# expected: list of (primitive, key_size, curve) tuples, one per real key.
# "known_limit" cases document what the scanner is NOT expected to find;
# they are reported separately and do not count as errors.
# ----------------------------------------------------------------------

PY_HEADER = (
    "from Crypto.PublicKey import RSA\n"
    "from cryptography.hazmat.primitives.asymmetric import ec, rsa\n"
)

CORPUS: list[dict[str, Any]] = [
    {
        "name": "py_pycryptodome_rsa",
        "language": "python",
        "source": PY_HEADER + "k = RSA.generate(2048)\n",
        "expected": [("RSA", 2048, None)],
    },
    {
        "name": "py_cryptography_rsa_keyword",
        "language": "python",
        "source": PY_HEADER
        + "k = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n",
        "expected": [("RSA", 3072, None)],
    },
    {
        "name": "py_cryptography_ecc",
        "language": "python",
        "source": PY_HEADER + "k = ec.generate_private_key(ec.SECP256R1())\n",
        "expected": [("ECC", None, "SECP256R1")],
    },
    {
        "name": "py_multiple_keys",
        "language": "python",
        "source": PY_HEADER
        + "a = RSA.generate(4096)\nb = ec.generate_private_key(ec.SECP384R1())\n",
        "expected": [("RSA", 4096, None), ("ECC", None, "SECP384R1")],
    },
    {
        "name": "py_import_alias",
        "language": "python",
        "source": "import cryptography.hazmat.primitives.asymmetric.ec as curves\n"
        "k = curves.generate_private_key(curves.SECP256R1())\n",
        "expected": [("ECC", None, "SECP256R1")],
    },
    {
        "name": "py_negative_symmetric_only",
        "language": "python",
        "source": "import hashlib\nh = hashlib.sha256(b'x').hexdigest()\n",
        "expected": [],
    },
    {
        "name": "py_negative_in_comment_and_string",
        "language": "python",
        "source": PY_HEADER
        + "# RSA.generate(2048)\ns = 'RSA.generate(2048)'\n",
        "expected": [],
    },
    {
        "name": "cpp_rsa_generate_key_ex",
        "language": "cpp",
        "source": "RSA_generate_key_ex(rsa, 2048, e, nullptr);\n",
        "expected": [("RSA", 2048, None)],
    },
    {
        "name": "cpp_evp_rsa_gen",
        "language": "cpp",
        "source": "EVP_PKEY *k = EVP_RSA_gen(3072);\n",
        "expected": [("RSA", 3072, None)],
    },
    {
        "name": "cpp_evp_ctx_rsa_with_bits",
        "language": "cpp",
        "source": "ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);\n"
        "EVP_PKEY_keygen_init(ctx);\n"
        "EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 4096);\n",
        "expected": [("RSA", 4096, None)],
    },
    {
        "name": "cpp_ec_key_by_curve",
        "language": "cpp",
        "source": "EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);\n",
        "expected": [("ECC", None, "NID_X9_62_prime256v1")],
    },
    {
        "name": "cpp_x25519",
        "language": "cpp",
        "source": "ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);\n",
        "expected": [("ECC", None, "X25519")],
    },
    {
        "name": "cpp_negative_commented_out",
        "language": "cpp",
        "source": "// RSA_generate_key_ex(rsa, 2048, e, nullptr);\n"
        "/* EVP_RSA_gen(2048); */\nEVP_aes_256_gcm();\n",
        "expected": [],
    },
    {
        "name": "cpp_negative_aes_sha",
        "language": "cpp",
        "source": "EVP_Digest(d, n, md, &len, EVP_sha256(), nullptr);\n",
        "expected": [],
    },
    # Harder cases: these need a syntax tree or traced values.
    {
        "name": "py_direct_function_import",
        "language": "python",
        "source": "from Crypto.PublicKey.RSA import generate\nk = generate(2048)\n",
        "expected": [("RSA", 2048, None)],
    },
    {
        "name": "py_size_in_constant",
        "language": "python",
        "source": PY_HEADER + "BITS = 3072\nk = RSA.generate(BITS)\n",
        "expected": [("RSA", 3072, None)],
    },
    {
        "name": "py_positional_rsa_exponent",
        "language": "python",
        "source": PY_HEADER + "k = rsa.generate_private_key(65537, 2048)\n",
        "expected": [("RSA", 2048, None)],
    },
    {
        "name": "cpp_size_in_constant",
        "language": "cpp",
        "source": "static const int kBits = 3072;\n"
                  "void f(RSA *r) { RSA_generate_key_ex(r, kBits, e, nullptr); }\n",
        "expected": [("RSA", 3072, None)],
    },
    {
        "name": "cpp_size_in_macro",
        "language": "cpp",
        "source": "#define BITS 2048\n"
                  "void f(RSA *r) { RSA_generate_key_ex(r, BITS, e, nullptr); }\n",
        "expected": [("RSA", 2048, None)],
    },
    {
        "name": "cpp_curve_in_parameter",
        "language": "cpp",
        "source": "void f(int curve) { EC_KEY_new_by_curve_name(curve); }\n",
        "expected": [("ECC", None, None)],
    },
    {
        "name": "cpp_negative_disabled_code",
        "language": "cpp",
        "source": "#if 0\nvoid f() { EVP_RSA_gen(1024); }\n#endif\n",
        "expected": [],
    },
]

# Cases the scanners are known to miss or mishandle.
KNOWN_LIMITS: list[dict[str, Any]] = [
    {
        "name": "py_rsa_wrapped_in_helper",
        "language": "python",
        "source": PY_HEADER
        + "def make(bits):\n    return RSA.generate(bits)\nk = make(2048)\n",
        "expected": [("RSA", 2048, None)],
        "why": "The key is found inside the helper, but values are not followed "
               "from a caller into a function, so its size is unknown.",
    },
    {
        "name": "py_loader_without_evidence",
        "language": "python",
        "source": "from cryptography.hazmat.primitives import serialization\n"
                  "k = serialization.load_pem_private_key(rsa_pem, None)\n",
        "expected": [("RSA", None, None)],
        "why": "The loader accepts any algorithm and nothing else in the file "
               "says which one, so it is reported as an unknown key.",
    },
    {
        "name": "cpp_call_inside_macro",
        "language": "cpp",
        "source": "#define MAKE_KEY() EVP_RSA_gen(2048)\nvoid f() { MAKE_KEY(); }\n",
        "expected": [("RSA", 2048, None)],
        "why": "The preprocessor is not run, so calls in macro bodies are not seen.",
    },
]


def _signature(finding) -> tuple:
    return (finding.primitive, finding.key_size, finding.curve)


def _score_case(
    case: dict[str, Any], cpp_engine: str = "ast"
) -> tuple[int, int, int]:
    """Return (true_positives, false_positives, false_negatives)."""

    found = [
        _signature(f)
        for f in scan_text(
            case["source"], case["name"], case["language"], cpp_engine
        )
    ]
    expected = list(case["expected"])

    tp = 0
    for item in found:
        if item in expected:
            expected.remove(item)
            tp += 1

    fp = len(found) - tp
    fn = len(expected)
    return tp, fp, fn


def _prf(tp: int, fp: int, fn: int) -> dict[str, float]:
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall)
        else 0.0
    )
    return {
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
    }


def benchmark_accuracy() -> dict[str, Any]:
    """Score every scanner on the labelled corpus."""

    # (label, language, cpp_engine) - one row of results per scanner
    scanners = [
        ("python", "python", "ast"),
        ("cpp_ast", "cpp", "ast"),
        ("cpp_extended", "cpp", "extended"),
        ("cpp_basic", "cpp", "basic"),
    ]

    by_scanner: dict[str, dict[str, Any]] = {}
    case_results = []

    for label, language, engine in scanners:
        counts = {"tp": 0, "fp": 0, "fn": 0}
        for case in CORPUS:
            if case["language"] != language:
                continue
            tp, fp, fn = _score_case(case, engine)
            counts["tp"] += tp
            counts["fp"] += fp
            counts["fn"] += fn
            case_results.append(
                {"scanner": label, "name": case["name"],
                 "tp": tp, "fp": fp, "fn": fn}
            )
        by_scanner[label] = {**counts, **_prf(**counts)}

    limits = []
    for case in KNOWN_LIMITS:
        tp, fp, fn = _score_case(case)
        limits.append(
            {"name": case["name"], "why": case["why"],
             "handled_correctly": fp == 0 and fn == 0}
        )

    return {
        "cases": len(CORPUS),
        "by_scanner": by_scanner,
        "case_results": case_results,
        "known_limitations": limits,
    }


# ----------------------------------------------------------------------
# 2. Throughput
# ----------------------------------------------------------------------

def _python_source(keys: int) -> str:
    block = (
        "def helper_{i}(x):\n"
        "    total = x * 2\n"
        "    return total + {i}\n"
        "\n"
        "key_{i} = RSA.generate(2048)\n"
        "\n"
    )
    return PY_HEADER + "".join(block.format(i=i) for i in range(keys))


def _cpp_source(keys: int) -> str:
    block = (
        "int helper_{i}(int x) {{\n"
        "    return x * 2 + {i};\n"
        "}}\n"
        "RSA_generate_key_ex(rsa_{i}, 2048, e, nullptr);\n"
        "\n"
    )
    return "".join(block.format(i=i) for i in range(keys))


def _median_ms(function, repeats: int) -> float:
    timings = []
    for _ in range(repeats):
        start = time.perf_counter()
        function()
        timings.append((time.perf_counter() - start) * 1000)
    return statistics.median(timings)


def benchmark_throughput(
    sizes: tuple[int, ...] = (10, 100, 1000, 5000),
    repeats: int = 5,
) -> list[dict[str, Any]]:
    """Time every scanner on inputs with N key-generation calls."""

    results = []

    # (label, language, cpp_engine, source builder)
    scanners = [
        ("python", "python", "ast", _python_source),
        ("cpp_ast", "cpp", "ast", _cpp_source),
        ("cpp_extended", "cpp", "extended", _cpp_source),
        ("cpp_basic", "cpp", "basic", _cpp_source),
    ]

    for label, language, engine, builder in scanners:
        for keys in sizes:
            source = builder(keys)
            lines = source.count("\n")
            ms = _median_ms(
                lambda: scan_text(source, "bench", language, engine), repeats
            )
            results.append(
                {
                    "scanner": label,
                    "keys": keys,
                    "lines": lines,
                    "median_ms": round(ms, 2),
                    "lines_per_second": int(lines / (ms / 1000)) if ms else None,
                }
            )

    return results


# ----------------------------------------------------------------------
# 3. Cryptographic primitives
# ----------------------------------------------------------------------

def benchmark_crypto(repeats: int = 5) -> dict[str, Any]:
    """Key-generation timings for classical and (if installed) PQC."""

    results: dict[str, Any] = {}

    try:
        from cryptography.hazmat.primitives.asymmetric import ec, rsa, x25519

        def timed(label, function, reps):
            results[label] = {
                "median_ms": round(_median_ms(function, reps), 3),
                "runs": reps,
            }

        timed("RSA-2048 keygen",
              lambda: rsa.generate_private_key(65537, 2048), max(3, repeats // 2))
        timed("RSA-3072 keygen",
              lambda: rsa.generate_private_key(65537, 3072), 3)
        timed("ECDH P-256 keygen",
              lambda: ec.generate_private_key(ec.SECP256R1()), repeats * 4)
        timed("X25519 keygen",
              lambda: x25519.X25519PrivateKey.generate(), repeats * 4)
    except ImportError:
        results["classical"] = {
            "skipped": "install 'cryptography' to measure RSA/ECC"
        }

    try:
        import oqs  # type: ignore

        def mlkem_roundtrip():
            with oqs.KeyEncapsulation("ML-KEM-768") as receiver:
                public_key = receiver.generate_keypair()
                with oqs.KeyEncapsulation("ML-KEM-768") as sender:
                    ciphertext, _ = sender.encap_secret(public_key)
                receiver.decap_secret(ciphertext)

        results["ML-KEM-768 keygen+encaps+decaps"] = {
            "median_ms": round(_median_ms(mlkem_roundtrip, repeats * 4), 3),
            "runs": repeats * 4,
        }
    except Exception:  # ImportError or missing liboqs shared library
        results["ML-KEM-768"] = {
            "skipped": "install liboqs-python to measure ML-KEM"
        }

    return results


# ----------------------------------------------------------------------
# Entry points
# ----------------------------------------------------------------------

def run_benchmarks(include_crypto: bool = False, repeats: int = 5) -> dict[str, Any]:
    """Run all benchmarks and return one JSON-serialisable report."""

    report: dict[str, Any] = {
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "processor": platform.processor() or platform.machine(),
        },
        "accuracy": benchmark_accuracy(),
        "throughput": benchmark_throughput(repeats=repeats),
    }

    if include_crypto:
        report["crypto"] = benchmark_crypto(repeats=repeats)

    return report


def main():
    parser = argparse.ArgumentParser(description="PQC-Agility-Lab benchmarks")
    parser.add_argument("--output", default=None, help="write JSON report here")
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--no-crypto", action="store_true",
                        help="skip RSA/ECC/ML-KEM timings")
    args = parser.parse_args()

    report = run_benchmarks(include_crypto=not args.no_crypto, repeats=args.repeats)

    print(f"Accuracy ({report['accuracy']['cases']} corpus cases):")
    for label, acc in report["accuracy"]["by_scanner"].items():
        print(f"  {label:13} precision={acc['precision']} "
              f"recall={acc['recall']} f1={acc['f1']}")
    print("\nThroughput (median):")
    for row in report["throughput"]:
        print(f"  {row['scanner']:13} {row['keys']:5} keys "
              f"{row['lines']:6} lines  {row['median_ms']:9.2f} ms")
    if "crypto" in report:
        print("\nCrypto primitives (median):")
        for name, value in report["crypto"].items():
            print(f"  {name}: {value}")

    if args.output:
        path = Path(args.output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"\nReport written to: {path}")


if __name__ == "__main__":
    main()
