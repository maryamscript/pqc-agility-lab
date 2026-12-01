
import argparse

from pathlib import Path

from app.scanner.python_ast import scan_file
from app.scanner.cpp_analyzer import scan_cpp_file

from app.risk.cbom import (
    GENERATED_DIR,
    create_cbom,
    save_cbom,
    generate_policy,
)


# --------------------------------------------------------------
# Supported file extensions
# --------------------------------------------------------------

PYTHON_EXTENSIONS = {".py"}

CPP_EXTENSIONS = {
    ".cpp",
    ".cc",
    ".cxx",
    ".h",
    ".hpp",
    ".hh",
    ".hxx",
    ".c",
}


# --------------------------------------------------------------
# Automatic language detection
# --------------------------------------------------------------

def detect_language(filename: str) -> str:

    extension = Path(filename).suffix.lower()

    if extension in PYTHON_EXTENSIONS:
        return "python"

    if extension in CPP_EXTENSIONS:
        return "cpp"

    raise ValueError(
        f"Unsupported file extension: {extension}"
    )


# --------------------------------------------------------------
# Unified scanning pipeline
# --------------------------------------------------------------

def run_scan(
    input_file: str,
    output_file: str | Path = GENERATED_DIR / "cbom.json",
    policy_file: str | Path = GENERATED_DIR / "config.yaml",
) -> dict:

    print(f"Scanning: {input_file}")

    language = detect_language(input_file)

    print(f"Detected language: {language}")

    # Select the appropriate scanner

    if language == "python":

        findings = scan_file(input_file)

    else:

        findings = scan_cpp_file(input_file)

    print(f"Findings discovered: {len(findings)}")

    # Generate CBOM and risk assessment

    cbom = create_cbom(findings)

    # Save CBOM

    save_cbom(
        cbom,
        output_file
    )

    # Generate and save migration policy

    generate_policy(
        cbom,
        policy_file
    )

    return cbom


# --------------------------------------------------------------
# Command-line interface
# --------------------------------------------------------------

def main():

    parser = argparse.ArgumentParser(
        description=(
            "PQC-Agility-Lab multi-language crypto scanner"
        )
    )

    parser.add_argument(
        "input",
        help="Source file to scan"
    )

    parser.add_argument(
        "--output",
        default=GENERATED_DIR / "cbom.json",
        help="Output CBOM JSON file"
    )

    parser.add_argument(
        "--policy",
        default=GENERATED_DIR / "config.yaml",
        help="Output policy YAML file"
    )

    args = parser.parse_args()

    try:

        cbom = run_scan(
            input_file=args.input,
            output_file=args.output,
            policy_file=args.policy
        )

    except (OSError, ValueError, SyntaxError) as error:

        parser.exit(
            status=1,
            message=f"Scan failed: {error}\n"
        )

    print()
    print("Scan complete.")

    print(
        f"Total findings: "
        f"{cbom['summary']['total_findings']}"
    )

    print(
        f"Quantum-vulnerable findings: "
        f"{cbom['summary']['quantum_vulnerable']}"
    )


if __name__ == "__main__":
    main()
